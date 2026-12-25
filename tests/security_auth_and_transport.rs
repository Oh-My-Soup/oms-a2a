//! Regression tests for JWT/JWKS auth hardening, mTLS attribute isolation & revocation,
//! OAuth/OIDC issuer matching & parameter validation, fail-closed redaction, CLI secret Debug &
//! file bounds, network policy IPv6/port checks, HTTP redirect Host rewriting, and rate limiting.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use ed25519_dalek::{Signer as _, SigningKey as Ed25519SigningKey};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::{body::Incoming, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder as AutoConnBuilder,
};
use oms_a2a::{
    auth::{
        ApiKeyAuthenticator, ApiKeyLocation, AuthContext, AuthorizationCodeConfig,
        BasicAuthAuthenticator, BearerTokenAuthenticator, ClientCertIdentity, InboundAuthenticator,
        JwtAuthenticator, JwtValidationConfig, MtlsAuthenticator, MtlsMatchRule,
        OAuth2ClientCredentialsProvider, PkceChallenge, RemoteJwksSource, TlsClientConfig,
        TlsServerConfig, TokenBucketRateLimiter, build_authorization_code_pkce_request,
        constant_time_eq_str, discover_oauth_metadata, exchange_authorization_code,
        sign_compact_jwt, start_device_authorization,
    },
    cli::{
        BridgeArgs, Cli, CliCommand, GlobalClientArgs, PushConfigCommand, ServeArgs, execute_cli,
    },
    error::A2aError,
    model::{
        AgentCapabilities, AgentCard, AgentInterface, Message, PROTOCOL_BINDING_HTTP_JSON,
        SecretString, TaskState, Timestamp, ids::redact_secrets_in_text,
    },
    net_policy::{NetPolicy, RedirectMode, UrlPurpose},
    runtime::{
        A2aExecutor, CallerIdentity, ExecutionContext, ExecutionOutcome, RuntimeLimits,
        TaskEventSink, TaskRuntime,
    },
    server::{A2aServer, A2aServerConfig},
    signing::{Jwks, PrivateSigningKey},
    transport::{PinnedHttpClient, TransportRequest},
};
use rcgen::{CertificateParams, DistinguishedName, DnType, Issuer, KeyPair, SanType};
use serde_json::json;
use tokio::net::TcpListener;

fn sign_raw_jwt_with_header(
    seed: [u8; 32],
    header_json: &serde_json::Value,
    claims_json: &serde_json::Value,
) -> String {
    let hdr_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header_json).unwrap());
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims_json).unwrap());
    let signing_input = format!("{hdr_b64}.{payload_b64}");
    let signing_key = Ed25519SigningKey::from_bytes(&seed);
    let sig = signing_key.sign(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    format!("{signing_input}.{sig_b64}")
}

#[tokio::test]
async fn jwt_enforces_numeric_date_floats_required_exp_boundary_and_jwks_single_flight_miss_cache()
{
    let signer = PrivateSigningKey::from_ed25519_seed("jwt-k1", [33_u8; 32]).unwrap();
    let jwks = Jwks {
        keys: vec![signer.to_public_jwk().unwrap()],
    };
    let jwks_bytes = Bytes::from(serde_json::to_vec(&jwks).unwrap());
    let fetch_count = Arc::new(AtomicUsize::new(0));
    let fc = Arc::clone(&fetch_count);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let jwks_addr = listener.local_addr().unwrap();
    let jwks_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let body = jwks_bytes.clone();
            let counter = Arc::clone(&fc);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |_req: Request<Incoming>| {
                    let resp_body = body.clone();
                    let req_counter = Arc::clone(&counter);
                    async move {
                        req_counter.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "application/json")
                                .body(Full::new(resp_body))
                                .unwrap(),
                        )
                    }
                });
                drop(
                    AutoConnBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await,
                );
            });
        }
    });

    let http_client = PinnedHttpClient::new(
        NetPolicy::insecure_loopback_for_tests(),
        &TlsClientConfig::default(),
    )
    .unwrap();
    let auth = Arc::new(
        JwtAuthenticator::from_remote_jwks(
            RemoteJwksSource {
                jwks_url: format!("http://{jwks_addr}/.well-known/jwks.json"),
                http_client,
                cache_ttl: Duration::from_secs(60),
            },
            JwtValidationConfig {
                clock_skew_secs: 0,
                ..JwtValidationConfig::default()
            },
        )
        .with_refresh_cooldown(Duration::from_secs(60)),
    );

    let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
    let now = Timestamp::now_utc().seconds();

    // 1. Concurrent stampede of unknown `kid`s MUST coalesce into exactly 1 remote JWKS GET, and
    //    subsequent unknown `kid`s within cooldown MUST NOT issue additional HTTP fetches.
    let mut handles = Vec::new();
    for idx in 0..8 {
        let auth_clone = Arc::clone(&auth);
        let unknown_signer =
            PrivateSigningKey::from_ed25519_seed(format!("unknown-{idx}"), [44_u8; 32]).unwrap();
        let jwt = sign_compact_jwt(
            &unknown_signer,
            &json!({"sub": "attacker", "exp": now + 300}),
        )
        .unwrap();
        handles.push(tokio::spawn(async move {
            let mut hdrs = HeaderMap::new();
            hdrs.insert(
                header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {}", jwt.expose_secret())).unwrap(),
            );
            let ctx = AuthContext {
                headers: &hdrs,
                query: None,
                client_cert: None,
                remote_addr: peer,
            };
            auth_clone.authenticate(&ctx).await
        }));
    }
    for handle in handles {
        assert!(handle.await.unwrap().is_err());
    }
    assert_eq!(
        fetch_count.load(Ordering::SeqCst),
        1,
        "single-flight lock + miss cache must coalesce concurrent unknown-kid fetches into 1 HTTP GET"
    );

    // Another unknown `kid` immediately after MUST still hit the cooldown miss cache (still 1 GET).
    let another_unknown =
        PrivateSigningKey::from_ed25519_seed("unknown-later", [45_u8; 32]).unwrap();
    let another_jwt = sign_compact_jwt(
        &another_unknown,
        &json!({"sub": "attacker", "exp": now + 300}),
    )
    .unwrap();
    let mut hdrs = HeaderMap::new();
    hdrs.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", another_jwt.expose_secret())).unwrap(),
    );
    let ctx = AuthContext {
        headers: &hdrs,
        query: None,
        client_cert: None,
        remote_addr: peer,
    };
    assert!(auth.authenticate(&ctx).await.is_err());
    assert_eq!(fetch_count.load(Ordering::SeqCst), 1);

    // 2. Expired float `NumericDate` (`exp: 1700000000.0`) MUST be rejected (not silently skipped).
    let expired_float =
        sign_compact_jwt(&signer, &json!({"sub": "alice", "exp": 1_700_000_000.0})).unwrap();
    hdrs.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", expired_float.expose_secret())).unwrap(),
    );
    assert!(
        auth.authenticate(&AuthContext {
            headers: &hdrs,
            query: None,
            client_cert: None,
            remote_addr: peer,
        })
        .await
        .is_err()
    );

    // 3. Future float `nbf` MUST be rejected.
    let now_f64 = f64::from(u32::try_from(now).unwrap());
    let future_nbf = sign_compact_jwt(
        &signer,
        &json!({"sub": "alice", "exp": now_f64 + 600.0, "nbf": now_f64 + 300.5}),
    )
    .unwrap();
    hdrs.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", future_nbf.expose_secret())).unwrap(),
    );
    assert!(
        auth.authenticate(&AuthContext {
            headers: &hdrs,
            query: None,
            client_cert: None,
            remote_addr: peer,
        })
        .await
        .is_err()
    );

    // 4. Malformed non-numeric `exp` / `nbf` MUST be rejected.
    for bad_claims in [
        json!({"sub": "alice", "exp": "9999999999"}),
        json!({"sub": "alice", "exp": true}),
        json!({"sub": "alice", "exp": now + 300, "nbf": "not-a-number"}),
        json!({"sub": "alice"}), // missing `exp` rejected by default
        json!({"sub": "alice", "exp": now}), // exact `now >= exp + skew` rejected
    ] {
        let jwt = sign_compact_jwt(&signer, &bad_claims).unwrap();
        hdrs.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", jwt.expose_secret())).unwrap(),
        );
        assert!(
            auth.authenticate(&AuthContext {
                headers: &hdrs,
                query: None,
                client_cert: None,
                remote_addr: peer,
            })
            .await
            .is_err(),
            "JWT with claims {bad_claims} must be rejected"
        );
    }

    // 5. JWT header with `crit` or `b64: false` MUST be rejected.
    let crit_jwt = sign_raw_jwt_with_header(
        [33_u8; 32],
        &json!({"alg": "EdDSA", "kid": "jwt-k1", "crit": ["exp"]}),
        &json!({"sub": "alice", "exp": now + 300}),
    );
    hdrs.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {crit_jwt}")).unwrap(),
    );
    assert!(
        auth.authenticate(&AuthContext {
            headers: &hdrs,
            query: None,
            client_cert: None,
            remote_addr: peer,
        })
        .await
        .is_err()
    );

    let b64_false_jwt = sign_raw_jwt_with_header(
        [33_u8; 32],
        &json!({"alg": "EdDSA", "kid": "jwt-k1", "b64": false}),
        &json!({"sub": "alice", "exp": now + 300}),
    );
    hdrs.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {b64_false_jwt}")).unwrap(),
    );
    assert!(
        auth.authenticate(&AuthContext {
            headers: &hdrs,
            query: None,
            client_cert: None,
            remote_addr: peer,
        })
        .await
        .is_err()
    );

    // 6. Valid future float `exp` succeeds using cached key (still 1 JWKS fetch total!).
    let valid_float = sign_compact_jwt(
        &signer,
        &json!({"sub": "alice", "exp": now_f64 + 300.5, "nbf": now_f64 - 10.0}),
    )
    .unwrap();
    hdrs.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", valid_float.expose_secret())).unwrap(),
    );
    let identity = auth
        .authenticate(&AuthContext {
            headers: &hdrs,
            query: None,
            client_cert: None,
            remote_addr: peer,
        })
        .await
        .unwrap();
    assert_eq!(identity.principal(), "alice");
    assert_eq!(fetch_count.load(Ordering::SeqCst), 1);

    jwks_task.abort();
}

struct CountingRejectAuth {
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl InboundAuthenticator for CountingRejectAuth {
    async fn authenticate(&self, _ctx: &AuthContext<'_>) -> Result<CallerIdentity, A2aError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(A2aError::Unauthenticated {
            message: "rejected".to_owned(),
            challenge: None,
        })
    }
}

struct NoopExecutor;

#[async_trait]
impl A2aExecutor for NoopExecutor {
    async fn execute(
        &self,
        _ctx: ExecutionContext,
        sink: TaskEventSink,
    ) -> Result<ExecutionOutcome, A2aError> {
        sink.update_status(TaskState::Completed, Some(Message::agent_text("ok")), None)?;
        Ok(ExecutionOutcome::TaskUpdated)
    }
}

#[tokio::test]
async fn server_enforces_ip_rate_limit_before_invoking_authenticator() {
    let auth_calls = Arc::new(AtomicUsize::new(0));
    let auth = Arc::new(CountingRejectAuth {
        calls: Arc::clone(&auth_calls),
    });
    let limiter = Arc::new(TokenBucketRateLimiter::new(2, 0.01));

    let card = AgentCard {
        name: "RL Agent".to_owned(),
        description: "Rate-limited before auth".to_owned(),
        supported_interfaces: vec![AgentInterface {
            url: "http://127.0.0.1:0".to_owned(),
            protocol_binding: PROTOCOL_BINDING_HTTP_JSON.to_owned(),
            tenant: None,
            protocol_version: "1.0".to_owned(),
        }],
        provider: None,
        version: "1.0.0".to_owned(),
        documentation_url: None,
        capabilities: AgentCapabilities::default(),
        security_schemes: BTreeMap::new(),
        security_requirements: Vec::new(),
        default_input_modes: vec!["text/plain".to_owned()],
        default_output_modes: vec!["text/plain".to_owned()],
        skills: Vec::new(),
        signatures: Vec::new(),
        icon_url: None,
    };
    let runtime = Arc::new(TaskRuntime::new(
        card,
        None,
        Arc::new(NoopExecutor),
        RuntimeLimits::default(),
    ));
    let server = A2aServer::new(
        runtime,
        auth,
        Some(limiter),
        A2aServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            net_policy: NetPolicy::insecure_loopback_for_tests(),
            ..A2aServerConfig::default()
        },
    )
    .unwrap()
    .bind_and_spawn()
    .await
    .unwrap();

    let http = PinnedHttpClient::new(
        NetPolicy::insecure_loopback_for_tests(),
        &TlsClientConfig::default(),
    )
    .unwrap();
    let url = format!("{}/tasks", server.base_url());

    // First 2 requests consume the IP burst and reach `authenticate` (401).
    for _ in 0..2 {
        let mut hdrs = HeaderMap::new();
        hdrs.insert("A2A-Version", HeaderValue::from_static("1.0"));
        let resp = http
            .send_buffered(TransportRequest {
                method: Method::GET,
                url: &url,
                purpose: UrlPurpose::A2aEndpoint,
                headers: hdrs,
                body: Bytes::new(),
                redirect_mode: Some(RedirectMode::DenyAll),
                timeout: None,
                extra_sensitive_headers: &[],
                secrets_to_scrub: &[],
            })
            .await
            .unwrap();
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(auth_calls.load(Ordering::SeqCst), 2);

    // Subsequent requests MUST fail with 429 BEFORE touching `authenticate()`!
    for _ in 0..4 {
        let mut hdrs = HeaderMap::new();
        hdrs.insert("A2A-Version", HeaderValue::from_static("1.0"));
        let resp = http
            .send_buffered(TransportRequest {
                method: Method::GET,
                url: &url,
                purpose: UrlPurpose::A2aEndpoint,
                headers: hdrs,
                body: Bytes::new(),
                redirect_mode: Some(RedirectMode::DenyAll),
                timeout: None,
                extra_sensitive_headers: &[],
                secrets_to_scrub: &[],
            })
            .await
            .unwrap();
        assert_eq!(resp.status, StatusCode::TOO_MANY_REQUESTS);
    }
    assert_eq!(
        auth_calls.load(Ordering::SeqCst),
        2,
        "authenticator must not be invoked once IP rate limit is exhausted"
    );

    server.shutdown();
}

#[tokio::test]
async fn mtls_blocks_cross_attribute_cn_spoofing_namespaces_principals_and_supports_revocation() {
    // Generate a CA and a victim cert with SPIFFE URI SAN.
    let ca_kp = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
    let issuer = Issuer::from_params(&ca_params, &ca_kp);

    let victim_kp = KeyPair::generate().unwrap();
    let mut victim_params = CertificateParams::new(Vec::new()).unwrap();
    victim_params.subject_alt_names = vec![SanType::URI(
        "spiffe://oms.local/agent/victim"
            .to_owned()
            .try_into()
            .unwrap(),
    )];
    let victim_cert = victim_params.signed_by(&victim_kp, &issuer).unwrap();
    let victim_id = ClientCertIdentity::from_der(victim_cert.der()).unwrap();
    assert_eq!(
        victim_id.canonical_principal(),
        "mtls:uri:spiffe://oms.local/agent/victim"
    );

    // Attacker cert sets CommonName = victim's SHA-256 fingerprint AND another sets CN = victim's SPIFFE URI!
    let spoof_fp_kp = KeyPair::generate().unwrap();
    let mut spoof_fp_params = CertificateParams::new(Vec::new()).unwrap();
    let mut dn1 = DistinguishedName::new();
    dn1.push(DnType::CommonName, victim_id.sha256_fingerprint.clone());
    spoof_fp_params.distinguished_name = dn1;
    let spoof_fp_cert = spoof_fp_params.signed_by(&spoof_fp_kp, &issuer).unwrap();
    let spoof_fp_id = ClientCertIdentity::from_der(spoof_fp_cert.der()).unwrap();
    assert!(spoof_fp_id.canonical_principal().starts_with("mtls:cn:"));

    let spoof_uri_kp = KeyPair::generate().unwrap();
    let mut spoof_uri_params = CertificateParams::new(Vec::new()).unwrap();
    let mut dn2 = DistinguishedName::new();
    dn2.push(DnType::CommonName, "spiffe://oms.local/agent/victim");
    spoof_uri_params.distinguished_name = dn2;
    let spoof_uri_cert = spoof_uri_params.signed_by(&spoof_uri_kp, &issuer).unwrap();
    let spoof_uri_id = ClientCertIdentity::from_der(spoof_uri_cert.der()).unwrap();
    assert_eq!(
        spoof_uri_id.canonical_principal(),
        "mtls:cn:spiffe://oms.local/agent/victim"
    );
    assert_ne!(
        victim_id.canonical_principal(),
        spoof_uri_id.canonical_principal()
    );

    let victim_caller = CallerIdentity::new("victim-svc", None, ["tasks:*"], "mTLS").unwrap();
    let auth = MtlsAuthenticator::any_verified_client()
        .with_allowed_fingerprint(victim_id.sha256_fingerprint.clone(), victim_caller.clone())
        .with_allowed_uri_san("spiffe://oms.local/agent/victim", victim_caller.clone())
        .with_allowed_rule(
            MtlsMatchRule::DnsSan("only-dns.example.com".to_owned()),
            victim_caller,
        );

    let hdrs = HeaderMap::new();
    let peer: SocketAddr = "127.0.0.1:40001".parse().unwrap();

    // Legitimate victim cert succeeds.
    assert_eq!(
        auth.authenticate(&AuthContext {
            headers: &hdrs,
            query: None,
            client_cert: Some(&victim_id),
            remote_addr: peer,
        })
        .await
        .unwrap()
        .principal(),
        "victim-svc"
    );

    // Spoofed CN == victim fingerprint MUST FAIL!
    assert!(
        auth.authenticate(&AuthContext {
            headers: &hdrs,
            query: None,
            client_cert: Some(&spoof_fp_id),
            remote_addr: peer,
        })
        .await
        .is_err()
    );

    // Spoofed CN == victim SPIFFE URI MUST FAIL!
    assert!(
        auth.authenticate(&AuthContext {
            headers: &hdrs,
            query: None,
            client_cert: Some(&spoof_uri_id),
            remote_addr: peer,
        })
        .await
        .is_err()
    );

    // Revoking by fingerprint OR serial MUST deny the victim cert immediately.
    let revoked_by_fp = auth
        .clone()
        .with_revoked_fingerprint(&victim_id.sha256_fingerprint);
    assert!(
        revoked_by_fp
            .authenticate(&AuthContext {
                headers: &hdrs,
                query: None,
                client_cert: Some(&victim_id),
                remote_addr: peer,
            })
            .await
            .is_err()
    );

    let revoked_by_serial = auth.with_revoked_serial(&victim_id.serial_hex);
    assert!(
        revoked_by_serial
            .authenticate(&AuthContext {
                headers: &hdrs,
                query: None,
                client_cert: Some(&victim_id),
                remote_addr: peer,
            })
            .await
            .is_err()
    );

    // Invalid CRL PEM fails closed when building TLS server config.
    let srv_kp = KeyPair::generate().unwrap();
    let srv_cert = CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .signed_by(&srv_kp, &issuer)
        .unwrap();
    let bad_crl_cfg =
        TlsServerConfig::new(srv_cert.pem(), SecretString::new(srv_kp.serialize_pem()))
            .with_client_ca(ca_cert.pem(), oms_a2a::auth::ClientAuthMode::Required)
            .with_client_crl_pem("not-a-valid-crl-pem");
    assert!(bad_crl_cfg.build_rustls_config().is_err());
}

#[tokio::test]
async fn oauth_discovery_enforces_issuer_match_and_oauth_flows_validate_inputs() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let expected_origin = format!("http://{addr}");
    let eo = expected_origin.clone();

    let server_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let origin = eo.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let orig = origin.clone();
                    async move {
                        let body = match req.uri().path() {
                            "/.well-known/openid-configuration" => json!({
                                "issuer": orig,
                                "token_endpoint": format!("{orig}/token")
                            }),
                            "/tenant1/.well-known/openid-configuration" => json!({
                                "issuer": format!("{orig}/tenant1")
                            }),
                            "/.well-known/oauth-authorization-server/tenant2" => json!({
                                "issuer": format!("{orig}/tenant2")
                            }),
                            "/mixup/.well-known/openid-configuration" => json!({
                                "issuer": "https://honest-idp.example.com"
                            }),
                            "/query-iss/.well-known/openid-configuration" => json!({
                                "issuer": format!("{orig}/query-iss?evil=1")
                            }),
                            "/token-bad-type" => json!({
                                "access_token": "tok",
                                "token_type": "MAC",
                                "expires_in": 300
                            }),
                            "/token-expired" => json!({
                                "access_token": "tok",
                                "token_type": "Bearer",
                                "expires_in": 0
                            }),
                            "/device-bad" => json!({
                                "device_code": "",
                                "user_code": "ABCD",
                                "verification_uri": "https://example.com/verify",
                                "expires_in": 0
                            }),
                            _ => json!({"error": "not found"}),
                        };
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "application/json")
                                .body(Full::new(Bytes::from(serde_json::to_vec(&body).unwrap())))
                                .unwrap(),
                        )
                    }
                });
                drop(
                    AutoConnBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await,
                );
            });
        }
    });

    let http = PinnedHttpClient::new(
        NetPolicy::insecure_loopback_for_tests(),
        &TlsClientConfig::default(),
    )
    .unwrap();

    // Exact matches pass: root, OIDC path-appended, RFC 8414 path-inserted.
    let root_meta = discover_oauth_metadata(
        &http,
        &format!("{expected_origin}/.well-known/openid-configuration"),
    )
    .await
    .unwrap();
    assert_eq!(root_meta.issuer, expected_origin);

    let oidc_path = discover_oauth_metadata(
        &http,
        &format!("{expected_origin}/tenant1/.well-known/openid-configuration"),
    )
    .await
    .unwrap();
    assert_eq!(oidc_path.issuer, format!("{expected_origin}/tenant1"));

    let rfc8414_path = discover_oauth_metadata(
        &http,
        &format!("{expected_origin}/.well-known/oauth-authorization-server/tenant2"),
    )
    .await
    .unwrap();
    assert_eq!(rfc8414_path.issuer, format!("{expected_origin}/tenant2"));

    // Mix-up mismatched issuer and query-bearing issuer MUST FAIL!
    assert!(
        discover_oauth_metadata(
            &http,
            &format!("{expected_origin}/mixup/.well-known/openid-configuration")
        )
        .await
        .is_err()
    );
    assert!(
        discover_oauth_metadata(
            &http,
            &format!("{expected_origin}/query-iss/.well-known/openid-configuration")
        )
        .await
        .is_err()
    );

    // PKCE verifier length & charset checks (RFC 7636 §4.1).
    assert!(PkceChallenge::try_from_verifier(SecretString::new("too-short")).is_err());
    assert!(PkceChallenge::try_from_verifier(SecretString::new("a".repeat(129))).is_err());
    assert!(PkceChallenge::try_from_verifier(SecretString::new("bad!char".repeat(8))).is_err());
    assert!(PkceChallenge::try_from_verifier(SecretString::new("A".repeat(43))).is_ok());

    // Redirect URI validation rejects plaintext non-loopback http, fragments, and userinfo.
    for bad_redirect in [
        "http://attacker.example.com/cb",
        "https://app.example.com/cb#frag",
        "https://user:pass@app.example.com/cb",
        "javascript:alert(1)",
    ] {
        let cfg = AuthorizationCodeConfig {
            authorization_url: "https://idp.example.com/authorize".to_owned(),
            token_url: "https://idp.example.com/token".to_owned(),
            client_id: "client-1".to_owned(),
            client_secret: None,
            redirect_uri: bad_redirect.to_owned(),
            scopes: vec!["openid".to_owned()],
        };
        assert!(
            build_authorization_code_pkce_request(&http, &cfg).is_err(),
            "redirect_uri `{bad_redirect}` must be rejected"
        );
    }

    // `exchange_authorization_code` validates PKCE verifier.
    let valid_cfg = AuthorizationCodeConfig {
        authorization_url: "https://idp.example.com/authorize".to_owned(),
        token_url: format!("{expected_origin}/token-bad-type"),
        client_id: "client-1".to_owned(),
        client_secret: None,
        redirect_uri: "http://127.0.0.1:8080/cb".to_owned(),
        scopes: vec!["openid".to_owned()],
    };
    let bad_pkce = PkceChallenge {
        code_verifier: SecretString::new("short"),
        code_challenge: "x".to_owned(),
        method: "S256",
    };
    assert!(
        exchange_authorization_code(
            &http,
            &valid_cfg,
            &SecretString::new("auth-code"),
            &bad_pkce
        )
        .await
        .is_err()
    );

    // Client Credentials rejects empty secret, non-Bearer token_type, and `expires_in: 0`.
    let empty_sec = OAuth2ClientCredentialsProvider::new(
        format!("{expected_origin}/token-bad-type"),
        "cid",
        SecretString::new(""),
        Vec::new(),
    );
    assert!(empty_sec.access_token(&http).await.is_err());

    let bad_type = OAuth2ClientCredentialsProvider::new(
        format!("{expected_origin}/token-bad-type"),
        "cid",
        SecretString::new("sec"),
        Vec::new(),
    );
    assert!(bad_type.access_token(&http).await.is_err());

    let zero_ttl = OAuth2ClientCredentialsProvider::new(
        format!("{expected_origin}/token-expired"),
        "cid",
        SecretString::new("sec"),
        Vec::new(),
    );
    assert!(zero_ttl.access_token(&http).await.is_err());

    // Device authorization rejects empty device_code / zero expires_in.
    assert!(
        start_device_authorization(&http, &format!("{expected_origin}/device-bad"), "cid", &[])
            .await
            .is_err()
    );

    server_task.abort();
}

#[test]
fn redaction_handles_oversized_secrets_empty_secret_urls_violations_challenges_and_cli_debug() {
    // 1. Secret > 16 KiB MUST still be redacted (never silently skipped).
    let huge_secret = "S".repeat(20_000);
    let huge_secret_obj = SecretString::new(huge_secret.clone());
    let text = format!("prefix-{huge_secret}-suffix");
    let redacted = redact_secrets_in_text(&text, &[&huge_secret_obj]);
    assert!(!redacted.contains(&huge_secret));
    assert!(redacted.contains("<REDACTED>"));

    // 2. Public CLI types MUST redact all secrets in `Debug`.
    let global = GlobalClientArgs {
        bearer_token: Some("cli-bearer-secret-111".to_owned()),
        api_key: Some("cli-apikey-secret-222".to_owned()),
        basic_pass: Some("cli-basic-pass-333".to_owned()),
        ..GlobalClientArgs::default()
    };
    let g_dbg = format!("{global:?}");
    assert!(!g_dbg.contains("cli-bearer-secret-111"));
    assert!(!g_dbg.contains("cli-apikey-secret-222"));
    assert!(!g_dbg.contains("cli-basic-pass-333"));

    let push_cmd = PushConfigCommand::Create {
        url: "https://agent.example.com?k=q1".to_owned(),
        task_id: "t1".to_owned(),
        webhook_url: "https://hook.example.com?k=q2".to_owned(),
        token: Some("cli-wh-token-444".to_owned()),
        auth_scheme: Some("Bearer".to_owned()),
        auth_credentials: Some("cli-wh-cred-555".to_owned()),
    };
    let p_dbg = format!("{push_cmd:?}");
    assert!(!p_dbg.contains("cli-wh-token-444"));
    assert!(!p_dbg.contains("cli-wh-cred-555"));
    assert!(!p_dbg.contains("q1"));
    assert!(!p_dbg.contains("q2"));

    let serve = ServeArgs {
        bind: "127.0.0.1:8080".parse().unwrap(),
        name: "n".to_owned(),
        description: "d".to_owned(),
        tls_cert: None,
        tls_key: None,
        mtls_ca: None,
        server_bearer: Some("cli-srv-bearer-666".to_owned()),
        server_api_key: Some("cli-srv-key-777".to_owned()),
        allow_anonymous: false,
        sign_card: false,
    };
    let s_dbg = format!("{serve:?}");
    assert!(!s_dbg.contains("cli-srv-bearer-666"));
    assert!(!s_dbg.contains("cli-srv-key-777"));

    let bridge = BridgeArgs {
        bind: "127.0.0.1:8090".parse().unwrap(),
        skills: Vec::new(),
        peers: Vec::new(),
        bridge_bearer: Some("cli-bridge-bearer-888".to_owned()),
        tls_cert: None,
        tls_key: None,
    };
    let b_dbg = format!("{bridge:?}");
    assert!(!b_dbg.contains("cli-bridge-bearer-888"));
}

#[tokio::test]
async fn cli_rejects_oversized_text_file_and_auth_transport_security_guards_hold() {
    // 1. CLI `read_text_file` rejects files > 4 MiB with PayloadTooLarge.
    let dir = tempfile::tempdir().unwrap();
    let big_path = dir.path().join("oversized.json");
    std::fs::write(&big_path, vec![b' '; (4 * 1024 * 1024) + 128]).unwrap();
    let cli = Cli {
        global: GlobalClientArgs::default(),
        command: CliCommand::VerifyCard {
            card_file: Some(big_path),
            url: None,
            jwks_file: None,
            jwks_url: None,
            allow_jku_fetch: false,
            allowed_jku_origins: Vec::new(),
            mode: "any".to_owned(),
        },
    };
    let mut out = Vec::new();
    let err = execute_cli(cli, &mut out).await.unwrap_err();
    assert!(
        matches!(err, A2aError::PayloadTooLarge { .. }),
        "expected PayloadTooLarge for >4MiB CLI file, got {err:?}"
    );
    drop(dir);

    // 2. IPv6 RFC 5180 benchmarking (`2001:2::/48`) and port `:0` blocked by `NetPolicy`.
    let strict = NetPolicy::strict();
    assert!(
        strict.validate_ip("2001:2::1".parse().unwrap()).is_err(),
        "2001:2::/48 benchmarking IPv6 must be blocked"
    );
    assert!(
        strict
            .validate_url_syntax("https://public.example.com:0/rpc", UrlPurpose::A2aEndpoint)
            .is_err(),
        "port 0 must be rejected"
    );

    // 3. Duplicate `Authorization` / API key headers MUST be rejected; HTTP/2 multi-`Cookie`
    //    headers MUST be scanned cleanly!
    let caller = CallerIdentity::new("u1", None, ["tasks:*"], "Bearer").unwrap();
    let bearer_auth = BearerTokenAuthenticator::default()
        .with_token(SecretString::new("good-tok"), caller.clone());
    let mut dup_hdrs = HeaderMap::new();
    dup_hdrs.append(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer good-tok"),
    );
    dup_hdrs.append(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer evil-tok"),
    );
    let peer: SocketAddr = "127.0.0.1:40002".parse().unwrap();
    assert!(
        bearer_auth
            .authenticate(&AuthContext {
                headers: &dup_hdrs,
                query: None,
                client_cert: None,
                remote_addr: peer,
            })
            .await
            .is_err(),
        "duplicate Authorization header must be rejected"
    );

    let basic_auth = BasicAuthAuthenticator::new("oms-test").with_user(
        "alice",
        SecretString::new("pw"),
        caller.clone(),
    );
    assert!(
        basic_auth
            .authenticate(&AuthContext {
                headers: &dup_hdrs,
                query: None,
                client_cert: None,
                remote_addr: peer,
            })
            .await
            .is_err()
    );

    let cookie_auth = ApiKeyAuthenticator::new(ApiKeyLocation::Cookie, "a2a_key")
        .unwrap()
        .with_key(SecretString::new("cookie-secret"), caller);
    let mut h2_cookies = HeaderMap::new();
    h2_cookies.append(header::COOKIE, HeaderValue::from_static("session=abc"));
    h2_cookies.append(
        header::COOKIE,
        HeaderValue::from_static("a2a_key=cookie-secret"),
    );
    assert_eq!(
        cookie_auth
            .authenticate(&AuthContext {
                headers: &h2_cookies,
                query: None,
                client_cert: None,
                remote_addr: peer,
            })
            .await
            .unwrap()
            .principal(),
        "u1"
    );
    // Duplicate matching cookie name across headers MUST be rejected.
    h2_cookies.append(header::COOKIE, HeaderValue::from_static("a2a_key=other"));
    assert!(
        cookie_auth
            .authenticate(&AuthContext {
                headers: &h2_cookies,
                query: None,
                client_cert: None,
                remote_addr: peer,
            })
            .await
            .is_err()
    );

    // 4. `constant_time_eq_str` correctness on equal, unequal same-length, and unequal-length inputs.
    assert!(constant_time_eq_str("secret-123", "secret-123"));
    assert!(!constant_time_eq_str("secret-123", "secret-124"));
    assert!(!constant_time_eq_str("short", "much-longer-string"));

    // 5. `TokenBucketRateLimiter` refuses eviction-reset bypass when all slots are active/exhausted.
    let limiter = TokenBucketRateLimiter::new(1, 0.0001).with_max_buckets(16);
    for idx in 0..16 {
        assert!(
            limiter
                .check_and_consume(&format!("attacker-{idx}"))
                .is_ok()
        );
    }
    // All 16 buckets are exhausted (not idle/refilled); flooding fresh keys MUST fail closed
    // without evicting `attacker-0`!
    assert!(limiter.check_and_consume("flood-overflow").is_err());
    assert!(
        limiter.check_and_consume("attacker-0").is_err(),
        "attacker-0 bucket must NOT have been evicted and reset"
    );

    // 6. Cross-origin HTTP/1.1 redirect MUST overwrite `Host` header to the target host!
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_task = tokio::spawn(async move {
        if let Ok((stream, _)) = target_listener.accept().await {
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req: Request<Incoming>| async move {
                let host_hdr = req
                    .headers()
                    .get(header::HOST)
                    .and_then(|val| val.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Full::new(Bytes::from(host_hdr)))
                        .unwrap(),
                )
            });
            drop(
                AutoConnBuilder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await,
            );
        }
    });

    let redir_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redir_addr = redir_listener.local_addr().unwrap();
    let redir_task = tokio::spawn(async move {
        if let Ok((stream, _)) = redir_listener.accept().await {
            let io = TokioIo::new(stream);
            let svc = service_fn(move |_req: Request<Incoming>| async move {
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header(header::LOCATION, format!("http://{target_addr}/final"))
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
            });
            drop(
                AutoConnBuilder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await,
            );
        }
    });

    let http = PinnedHttpClient::new(
        NetPolicy::insecure_loopback_for_tests(),
        &TlsClientConfig::default(),
    )
    .unwrap();
    let mut initial_hdrs = HeaderMap::new();
    initial_hdrs.insert(
        header::HOST,
        HeaderValue::from_static("spoofed-old-host.example:1234"),
    );
    let redir_resp = http
        .send_buffered(TransportRequest {
            method: Method::GET,
            url: &format!("http://{redir_addr}/start"),
            purpose: UrlPurpose::A2aEndpoint,
            headers: initial_hdrs,
            body: Bytes::new(),
            redirect_mode: Some(RedirectMode::PolicyChecked { max_hops: 2 }),
            timeout: None,
            extra_sensitive_headers: &[],
            secrets_to_scrub: &[],
        })
        .await
        .unwrap();
    assert_eq!(redir_resp.status, StatusCode::OK);
    assert_eq!(
        String::from_utf8_lossy(&redir_resp.body),
        target_addr.to_string(),
        "Host header must be overwritten to redirect target host:port"
    );

    target_task.abort();
    redir_task.abort();
}

#[tokio::test]
async fn jwt_remote_jwks_refreshes_expired_ttl_within_cooldown_and_failed_refresh_never_extends_ttl()
 {
    let signer = PrivateSigningKey::from_ed25519_seed("short-ttl-k1", [61_u8; 32]).unwrap();
    let unknown_signer = PrivateSigningKey::from_ed25519_seed("unknown-k2", [62_u8; 32]).unwrap();
    let jwks = Jwks {
        keys: vec![signer.to_public_jwk().unwrap()],
    };
    let jwks_bytes = Bytes::from(serde_json::to_vec(&jwks).unwrap());

    // Part A: `cache_ttl` (50ms) < default `refresh_cooldown` (30s) MUST NOT falsely reject valid
    // cached JWTs after `cache_ttl` elapses, while still suppressing unknown-`kid` refresh storms.
    let fetch_count_a = Arc::new(AtomicUsize::new(0));
    let fc_a = Arc::clone(&fetch_count_a);
    let body_a = jwks_bytes.clone();
    let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_a = listener_a.local_addr().unwrap();
    let task_a = tokio::spawn(async move {
        while let Ok((stream, _)) = listener_a.accept().await {
            let body = body_a.clone();
            let counter = Arc::clone(&fc_a);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |_req: Request<Incoming>| {
                    let resp_body = body.clone();
                    let req_counter = Arc::clone(&counter);
                    async move {
                        req_counter.fetch_add(1, Ordering::SeqCst);
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "application/json")
                                .body(Full::new(resp_body))
                                .unwrap(),
                        )
                    }
                });
                drop(
                    AutoConnBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await,
                );
            });
        }
    });

    let http_a = PinnedHttpClient::new(
        NetPolicy::insecure_loopback_for_tests(),
        &TlsClientConfig::default(),
    )
    .unwrap();
    // Default `refresh_cooldown` is 30s >> `cache_ttl` of 50ms.
    let auth_a = JwtAuthenticator::from_remote_jwks(
        RemoteJwksSource {
            jwks_url: format!("http://{addr_a}/.well-known/jwks.json"),
            http_client: http_a,
            cache_ttl: Duration::from_millis(50),
        },
        JwtValidationConfig {
            clock_skew_secs: 0,
            ..JwtValidationConfig::default()
        },
    );

    let peer: SocketAddr = "127.0.0.1:41001".parse().unwrap();
    let now = Timestamp::now_utc().seconds();
    let valid_jwt = sign_compact_jwt(&signer, &json!({"sub": "alice", "exp": now + 300})).unwrap();
    let unknown_jwt =
        sign_compact_jwt(&unknown_signer, &json!({"sub": "eve", "exp": now + 300})).unwrap();

    let mut valid_hdrs = HeaderMap::new();
    valid_hdrs.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", valid_jwt.expose_secret())).unwrap(),
    );
    let mut unknown_hdrs = HeaderMap::new();
    unknown_hdrs.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", unknown_jwt.expose_secret())).unwrap(),
    );

    assert_eq!(
        auth_a
            .authenticate(&AuthContext {
                headers: &valid_hdrs,
                query: None,
                client_cert: None,
                remote_addr: peer,
            })
            .await
            .unwrap()
            .principal(),
        "alice"
    );
    assert_eq!(fetch_count_a.load(Ordering::SeqCst), 1);

    // Wait past `cache_ttl` (50ms) while still well inside default 30s `refresh_cooldown`.
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        auth_a
            .authenticate(&AuthContext {
                headers: &valid_hdrs,
                query: None,
                client_cert: None,
                remote_addr: peer,
            })
            .await
            .unwrap()
            .principal(),
        "alice",
        "known active key must refresh cleanly after cache_ttl even when cache_ttl < refresh_cooldown"
    );
    assert_eq!(fetch_count_a.load(Ordering::SeqCst), 2);

    // Unknown `kid` MUST still be suppressed by `refresh_cooldown` even after `cache_ttl` elapses!
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        auth_a
            .authenticate(&AuthContext {
                headers: &unknown_hdrs,
                query: None,
                client_cert: None,
                remote_addr: peer,
            })
            .await
            .is_err()
    );
    assert_eq!(
        fetch_count_a.load(Ordering::SeqCst),
        2,
        "unknown kid must not trigger outbound JWKS fetch within refresh_cooldown"
    );

    // Part B: Failed JWKS refresh MUST NOT overwrite `store_fetched_at` and extend stale key TTL.
    let fail_mode = Arc::new(AtomicBool::new(false));
    let fm_srv = Arc::clone(&fail_mode);
    let fetch_count_b = Arc::new(AtomicUsize::new(0));
    let fc_b = Arc::clone(&fetch_count_b);
    let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_b = listener_b.local_addr().unwrap();
    let task_b = tokio::spawn(async move {
        while let Ok((stream, _)) = listener_b.accept().await {
            let body = jwks_bytes.clone();
            let flag = Arc::clone(&fm_srv);
            let counter = Arc::clone(&fc_b);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |_req: Request<Incoming>| {
                    let resp_body = body.clone();
                    let fail_flag = Arc::clone(&flag);
                    let req_counter = Arc::clone(&counter);
                    async move {
                        req_counter.fetch_add(1, Ordering::SeqCst);
                        if fail_flag.load(Ordering::SeqCst) {
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::SERVICE_UNAVAILABLE)
                                    .body(Full::new(Bytes::from_static(b"upstream error")))
                                    .unwrap(),
                            )
                        } else {
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, "application/json")
                                    .body(Full::new(resp_body))
                                    .unwrap(),
                            )
                        }
                    }
                });
                drop(
                    AutoConnBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await,
                );
            });
        }
    });

    let http_b = PinnedHttpClient::new(
        NetPolicy::insecure_loopback_for_tests(),
        &TlsClientConfig::default(),
    )
    .unwrap();
    let auth_b = JwtAuthenticator::from_remote_jwks(
        RemoteJwksSource {
            jwks_url: format!("http://{addr_b}/.well-known/jwks.json"),
            http_client: http_b,
            cache_ttl: Duration::from_millis(250),
        },
        JwtValidationConfig {
            clock_skew_secs: 0,
            ..JwtValidationConfig::default()
        },
    )
    .with_refresh_cooldown(Duration::from_millis(100));

    // Initial fetch succeeds at t=0.
    assert!(
        auth_b
            .authenticate(&AuthContext {
                headers: &valid_hdrs,
                query: None,
                client_cert: None,
                remote_addr: peer,
            })
            .await
            .is_ok()
    );
    assert_eq!(fetch_count_b.load(Ordering::SeqCst), 1);

    // Flip upstream JWKS to 503 and trigger a failing refresh at t≈115ms (> 100ms cooldown, < 250ms TTL).
    fail_mode.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(115)).await;
    assert!(
        auth_b
            .authenticate(&AuthContext {
                headers: &unknown_hdrs,
                query: None,
                client_cert: None,
                remote_addr: peer,
            })
            .await
            .is_err()
    );
    assert_eq!(fetch_count_b.load(Ordering::SeqCst), 2);

    // Original cache is still within 250ms TTL right after the failed refresh -> valid JWT passes.
    assert!(
        auth_b
            .authenticate(&AuthContext {
                headers: &valid_hdrs,
                query: None,
                client_cert: None,
                remote_addr: peer,
            })
            .await
            .is_ok()
    );

    // Sleep another 165ms (total ≈280ms > original 250ms TTL, though < 115ms + 250ms = 365ms).
    // Because the failed refresh at 115ms did NOT extend `store_fetched_at`, valid JWT MUST now
    // fail since the original TTL expired and upstream is still 503.
    tokio::time::sleep(Duration::from_millis(165)).await;
    assert!(
        auth_b
            .authenticate(&AuthContext {
                headers: &valid_hdrs,
                query: None,
                client_cert: None,
                remote_addr: peer,
            })
            .await
            .is_err(),
        "failed JWKS refresh must never extend stale key cache_ttl"
    );

    task_a.abort();
    task_b.abort();
}
