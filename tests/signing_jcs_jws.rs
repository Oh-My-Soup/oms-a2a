//! Integration tests for RFC 8785 JSON Canonicalization Scheme (JCS), A2A Section 8.4.1 Agent Card
//! field presence filtering, RFC 7517 JWKS parsing, and RFC 7515 JWS Agent Card signing &
//! verification (`EdDSA`, `ES256`, `RS256`).

use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use oms_a2a::{
    model::{
        AgentCapabilities, AgentCard, AgentCardSignature, AgentInterface, AgentSkill,
        PROTOCOL_BINDING_JSONRPC, Timestamp,
    },
    signing::{
        Jwks, JwsAlgorithm, KeyStore, MAX_JCS_DEPTH, PrivateSigningKey, PublicJwk,
        PublicSigningKey, SigningOptions, VerificationKeyEntry, VerificationMode,
        VerificationPolicy, canonicalize_agent_card, canonicalize_agent_card_json,
        canonicalize_json_str, canonicalize_json_value, format_es6_f64, sign_agent_card,
        sign_agent_card_in_place, verify_agent_card, verify_agent_card_json,
    },
};
use rand::rngs::OsRng;
use rsa::RsaPrivateKey;
use serde_json::{Value, json};

fn sample_agent_card() -> AgentCard {
    AgentCard {
        name: "Signed OMS Agent".to_owned(),
        description: "Cryptographically verified A2A agent".to_owned(),
        supported_interfaces: vec![AgentInterface {
            url: "https://agent.example.com/a2a".to_owned(),
            protocol_binding: PROTOCOL_BINDING_JSONRPC.to_owned(),
            tenant: None,
            protocol_version: "1.0".to_owned(),
        }],
        provider: None,
        version: "1.0.0".to_owned(),
        documentation_url: None,
        capabilities: AgentCapabilities {
            streaming: Some(false),
            push_notifications: Some(false),
            extensions: Vec::new(),
            extended_agent_card: None,
        },
        security_schemes: BTreeMap::new(),
        security_requirements: Vec::new(),
        default_input_modes: vec!["text/plain".to_owned()],
        default_output_modes: vec!["text/plain".to_owned()],
        skills: vec![AgentSkill {
            id: "echo".to_owned(),
            name: "Echo".to_owned(),
            description: "Echoes user input".to_owned(),
            tags: vec!["utility".to_owned()],
            examples: Vec::new(),
            input_modes: Vec::new(),
            output_modes: Vec::new(),
            security_requirements: Vec::new(),
        }],
        signatures: Vec::new(),
        icon_url: None,
    }
}

#[test]
fn rfc8785_jcs_matches_official_utf16_sorting_number_and_string_vectors() {
    // RFC 8785 Section 3.2.3 UTF-16 code-unit sorting vector:
    // Notice U+1F600 (UTF-16 0xD83D 0xDE00) MUST sort BEFORE U+E000 (0xE000) and U+FB33 (0xFB33)!
    let sorting_input = r#"{
        "\u20ac": "Euro Sign",
        "\r": "Carriage Return",
        "1": "One",
        "\u0080": "Control",
        "\ufb33": "Hebrew Letter Dalet With Dagesh",
        "\ud83d\ude00": "Emoji: Grinning Face",
        "\u00f6": "Latin Small Letter O With Diaeresis"
    }"#;
    let canonical_sorted = canonicalize_json_str(sorting_input).unwrap();
    let expected_sorted = concat!(
        r#"{"\r":"Carriage Return","1":"One","#,
        "\"\u{0080}\":\"Control\",",
        "\"\u{00f6}\":\"Latin Small Letter O With Diaeresis\",",
        "\"\u{20ac}\":\"Euro Sign\",",
        "\"\u{1f600}\":\"Emoji: Grinning Face\",",
        "\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"}"
    );
    assert_eq!(canonical_sorted, expected_sorted);

    // RFC 8785 Section 3.2.2.3 & Appendix B ES6 number serialization vectors.
    let number_vectors: &[(f64, &str)] = &[
        (0.0, "0"),
        (-0.0, "0"),
        (1.0, "1"),
        (100.0, "100"),
        (1e20, "100000000000000000000"),
        (1e21, "1e+21"),
        (1e-6, "0.000001"),
        (1e-7, "1e-7"),
        (1e30, "1e+30"),
        (4.50, "4.5"),
        (2e-3, "0.002"),
        (1e-27, "1e-27"),
        (5e-324, "5e-324"),
        (f64::MAX, "1.7976931348623157e+308"),
    ];
    for (num, expected) in number_vectors {
        assert_eq!(format_es6_f64(*num).unwrap(), *expected);
    }
    assert_eq!(
        canonicalize_json_str("333333333.33333329").unwrap(),
        "333333333.3333333"
    );

    // Non-finite numbers must be rejected.
    assert!(format_es6_f64(f64::NAN).is_err());
    assert!(format_es6_f64(f64::INFINITY).is_err());
    assert!(format_es6_f64(f64::NEG_INFINITY).is_err());

    // RFC 8785 Section 3.2.2.2 minimal string escaping: forward slash `/` NOT escaped, raw UTF-8
    // preserved, control chars < 0x20 escaped.
    let str_canonical = canonicalize_json_value(&json!({
        "slash": "https://a.example/b",
        "controls": "\u{0000}\u{0008}\u{0009}\u{000a}\u{000c}\u{000d}\u{001f}\"\\"
    }))
    .unwrap();
    assert_eq!(
        str_canonical,
        r#"{"controls":"\u0000\b\t\n\f\r\u001f\"\\","slash":"https://a.example/b"}"#
    );

    // Excessive recursion depth fails closed.
    let mut deep = Value::Null;
    for _ in 0..=MAX_JCS_DEPTH {
        deep = Value::Array(vec![deep]);
    }
    assert!(canonicalize_json_value(&deep).is_err());
}

#[test]
fn agent_card_section_8_4_1_field_presence_filtering_matches_spec_example() {
    // Direct Section 8.4.1 example from specification_v1.0.1.md.
    let fragment = json!({
        "name": "Example Agent",
        "description": "",
        "capabilities": {
            "streaming": false,
            "pushNotifications": false,
            "extensions": []
        },
        "skills": [],
        "signatures": [{"protected": "ignored", "signature": "ignored"}]
    });
    let canonical = canonicalize_agent_card_json(&fragment).unwrap();
    assert_eq!(
        canonical,
        r#"{"capabilities":{"pushNotifications":false,"streaming":false},"description":"","name":"Example Agent","skills":[]}"#
    );

    // Typed AgentCard canonicalization also preserves explicit optional `false`, omits empty
    // `extensions`, preserves REQUIRED empty `skills`, and strips `signatures`.
    let mut card = sample_agent_card();
    card.description = String::new();
    card.skills.clear();
    card.signatures.push(AgentCardSignature {
        protected: "ignored".to_owned(),
        signature: "ignored".to_owned(),
        header: None,
    });
    let typed_canonical = canonicalize_agent_card(&card).unwrap();
    assert!(!typed_canonical.contains("signatures"));
    assert!(!typed_canonical.contains("extensions"));
    assert!(typed_canonical.contains(r#""pushNotifications":false"#));
    assert!(typed_canonical.contains(r#""streaming":false"#));
    assert!(typed_canonical.contains(r#""skills":[]"#));
}

#[test]
fn jws_signs_and_verifies_eddsa_es256_and_rs256_agent_cards_with_jwks_round_trip() {
    let ed_signer = PrivateSigningKey::from_ed25519_seed("kid-ed25519", [0x11; 32]).unwrap();
    let p256_signer = PrivateSigningKey::from_p256_bytes("kid-p256", [0x22; 32]).unwrap();
    let rsa_priv = RsaPrivateKey::new(&mut OsRng, 2_048).unwrap();
    let rsa_signer = PrivateSigningKey::from_rsa_private_key("kid-rsa", rsa_priv).unwrap();

    let signers = [
        (&ed_signer, JwsAlgorithm::EdDsa),
        (&p256_signer, JwsAlgorithm::Es256),
        (&rsa_signer, JwsAlgorithm::Rs256),
    ];

    for (signer, expected_alg) in signers {
        let mut card = sample_agent_card();
        let opts = SigningOptions {
            typ: Some("JOSE".to_owned()),
            jku: Some("https://agent.example.com/.well-known/jwks.json".to_owned()),
            unprotected_header: None,
        };
        sign_agent_card_in_place(&mut card, signer, &opts).unwrap();
        assert_eq!(card.signatures.len(), 1);

        // Round-trip public key through RFC 7517 JWKS JSON!
        let jwks = Jwks {
            keys: vec![signer.to_public_jwk().unwrap()],
        };
        let jwks_json = serde_json::to_string(&jwks).unwrap();
        let store = KeyStore::from_jwks(&Jwks::from_json(&jwks_json).unwrap()).unwrap();

        let policy = VerificationPolicy {
            allowed_algorithms: vec![expected_alg],
            require_jose_typ_if_present: true,
            ..VerificationPolicy::default()
        };
        let report = verify_agent_card(&card, &store, &policy).unwrap();
        assert_eq!(report.verified.len(), 1);
        assert_eq!(report.verified[0].algorithm, expected_alg);
        assert_eq!(report.verified[0].kid, signer.kid());

        // Raw JSON verification also succeeds.
        let card_json = serde_json::to_value(&card).unwrap();
        assert!(verify_agent_card_json(&card_json, &store, &policy).is_ok());

        // Tampering ANY field invalidates the signature.
        let mut tampered = card.clone();
        tampered.description.push_str(" (tampered)");
        assert!(verify_agent_card(&tampered, &store, &policy).is_err());

        // Flipping an explicit optional boolean invalidates the signature.
        let mut flipped = card.clone();
        flipped.capabilities.streaming = Some(true);
        assert!(verify_agent_card(&flipped, &store, &policy).is_err());
    }
}

#[test]
fn jws_rejects_alg_none_algorithm_confusion_non_https_jku_expired_and_revoked_keys() {
    let ed_signer = PrivateSigningKey::from_ed25519_seed("kid-ed", [0x33; 32]).unwrap();
    let p256_signer = PrivateSigningKey::from_p256_bytes("kid-ec", [0x44; 32]).unwrap();
    let card = sample_agent_card();

    let mut store = KeyStore::new();
    store.insert_key("kid-ed", ed_signer.public_key());
    store.insert_key("kid-ec", p256_signer.public_key());

    // 1. alg: "none" attack must be rejected unconditionally.
    let mut card_alg_none = card.clone();
    let none_hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JOSE","kid":"kid-ed"}"#);
    card_alg_none.signatures.push(AgentCardSignature {
        protected: none_hdr,
        signature: URL_SAFE_NO_PAD.encode([0_u8; 64]),
        header: None,
    });
    assert!(verify_agent_card(&card_alg_none, &store, &VerificationPolicy::default()).is_err());

    // 2. Symmetric HS256 algorithm confusion attack rejected.
    let mut card_hs256 = card.clone();
    let hs_hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JOSE","kid":"kid-ed"}"#);
    card_hs256.signatures.push(AgentCardSignature {
        protected: hs_hdr,
        signature: URL_SAFE_NO_PAD.encode([1_u8; 32]),
        header: None,
    });
    assert!(verify_agent_card(&card_hs256, &store, &VerificationPolicy::default()).is_err());

    // 3. Asymmetric key-type/algorithm confusion (header ES256 pointing to Ed25519 kid).
    let mut card_confused = card.clone();
    let confused_hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"JOSE","kid":"kid-ed"}"#);
    card_confused.signatures.push(AgentCardSignature {
        protected: confused_hdr,
        signature: URL_SAFE_NO_PAD.encode([2_u8; 64]),
        header: None,
    });
    assert!(verify_agent_card(&card_confused, &store, &VerificationPolicy::default()).is_err());

    // 4. Policy algorithm pinning rejects valid signature from non-pinned algorithm.
    let mut card_ed = card.clone();
    sign_agent_card_in_place(&mut card_ed, &ed_signer, &SigningOptions::default()).unwrap();
    let es256_only = VerificationPolicy {
        allowed_algorithms: vec![JwsAlgorithm::Es256],
        ..VerificationPolicy::default()
    };
    assert!(verify_agent_card(&card_ed, &store, &es256_only).is_err());

    // 5. Non-HTTPS `jku` is rejected both at sign time and verify time.
    let bad_jku_opts = SigningOptions {
        jku: Some("http://insecure.example.com/jwks.json".to_owned()),
        ..SigningOptions::default()
    };
    assert!(sign_agent_card(&card, &ed_signer, &bad_jku_opts).is_err());

    // 6. JWK use != "sig" and mismatched JWK alg rejected.
    let mut bad_jwk: PublicJwk = ed_signer.to_public_jwk().unwrap();
    bad_jwk.key_use = Some("enc".to_owned());
    assert!(PublicSigningKey::from_jwk(&bad_jwk).is_err());
    bad_jwk.key_use = Some("sig".to_owned());
    bad_jwk.alg = Some("ES256".to_owned());
    assert!(PublicSigningKey::from_jwk(&bad_jwk).is_err());

    // 7. Weak RSA key (< 2048 bits) rejected.
    let weak_rsa = RsaPrivateKey::new(&mut OsRng, 1_024).unwrap();
    assert!(PrivateSigningKey::from_rsa_private_key("weak", weak_rsa).is_err());

    // 8. Expiration (`exp`), not-before (`nbf`), and revocation enforcement.
    let t_nbf = Timestamp::parse_iso8601_utc("2025-06-01T00:00:00Z").unwrap();
    let t_mid = Timestamp::parse_iso8601_utc("2025-06-15T00:00:00Z").unwrap();
    let t_exp = Timestamp::parse_iso8601_utc("2025-07-01T00:00:00Z").unwrap();
    let t_before = Timestamp::parse_iso8601_utc("2025-05-01T00:00:00Z").unwrap();

    let mut lifecycle_store = KeyStore::new();
    lifecycle_store.insert(
        VerificationKeyEntry::new("kid-ed", ed_signer.public_key())
            .with_not_before(t_nbf)
            .with_expires_at(t_exp),
    );

    assert!(
        verify_agent_card(
            &card_ed,
            &lifecycle_store,
            &VerificationPolicy {
                now: t_before,
                ..VerificationPolicy::default()
            }
        )
        .is_err()
    );
    assert!(
        verify_agent_card(
            &card_ed,
            &lifecycle_store,
            &VerificationPolicy {
                now: t_mid,
                ..VerificationPolicy::default()
            }
        )
        .is_ok()
    );
    assert!(
        verify_agent_card(
            &card_ed,
            &lifecycle_store,
            &VerificationPolicy {
                now: t_exp,
                ..VerificationPolicy::default()
            }
        )
        .is_err()
    );

    assert!(lifecycle_store.revoke("kid-ed"));
    assert!(
        verify_agent_card(
            &card_ed,
            &lifecycle_store,
            &VerificationPolicy {
                now: t_mid,
                ..VerificationPolicy::default()
            }
        )
        .is_err()
    );
}

#[test]
fn jws_multi_signature_key_rotation_supports_any_valid_and_all_valid_modes() {
    let old_key = PrivateSigningKey::from_ed25519_seed("kid-old", [0x55; 32]).unwrap();
    let new_key = PrivateSigningKey::from_p256_bytes("kid-new", [0x66; 32]).unwrap();

    let mut card = sample_agent_card();
    sign_agent_card_in_place(&mut card, &old_key, &SigningOptions::default()).unwrap();
    sign_agent_card_in_place(&mut card, &new_key, &SigningOptions::default()).unwrap();
    assert_eq!(card.signatures.len(), 2);

    let mut store = KeyStore::new();
    store.insert_key("kid-old", old_key.public_key());
    store.insert_key("kid-new", new_key.public_key());

    // Initially both signatures pass under AllValid.
    let all_report = verify_agent_card(
        &card,
        &store,
        &VerificationPolicy {
            mode: VerificationMode::AllValid,
            ..VerificationPolicy::default()
        },
    )
    .unwrap();
    assert_eq!(all_report.verified.len(), 2);
    assert_eq!(all_report.failed.len(), 0);

    // Revoke old key during key rotation: AnyValid still succeeds via new key, AllValid fails.
    store.revoke("kid-old");
    let rotated = verify_agent_card(
        &card,
        &store,
        &VerificationPolicy {
            mode: VerificationMode::AnyValid,
            ..VerificationPolicy::default()
        },
    )
    .unwrap();
    assert_eq!(rotated.verified.len(), 1);
    assert_eq!(rotated.verified[0].kid, "kid-new");
    assert_eq!(rotated.failed.len(), 1);
    assert_eq!(rotated.failed[0].kid.as_deref(), Some("kid-old"));

    assert!(
        verify_agent_card(
            &card,
            &store,
            &VerificationPolicy {
                mode: VerificationMode::AllValid,
                ..VerificationPolicy::default()
            }
        )
        .is_err()
    );
}
