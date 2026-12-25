//! Integration tests for SSRF-safe network policy, DNS pinning, redirect stripping, `A2A-Version`
//! and `A2A-Extensions` negotiation, OAuth 2.0 / OIDC flows, constant-time inbound authenticators,
//! JWT/JWKS verification, rate limiting, and TLS 1.3 + mutual TLS (mTLS) handshakes.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt as _, Full};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder as AutoConnBuilder,
};
use oms_a2a::{
    HEADER_A2A_EXTENSIONS, HEADER_A2A_VERSION,
    auth::{
        ApiKeyAuthenticator, ApiKeyLocation, AuthContext, AuthorizationCodeConfig,
        BasicAuthAuthenticator, BearerTokenAuthenticator, ClientAuthMode, CompositeAuthenticator,
        InboundAuthenticator, JwtAuthenticator, JwtValidationConfig, MtlsAuthenticator,
        OAuth2ClientCredentialsProvider, OutboundAuth, RemoteJwksSource, TlsClientConfig,
        TlsServerConfig, TokenBucketRateLimiter, build_authorization_code_pkce_request,
        discover_oauth_metadata, exchange_authorization_code, exchange_refresh_token,
        poll_device_token, sign_compact_jwt, start_device_authorization,
    },
    client::{A2aClient, A2aClientConfig, ProtocolBinding, SelectedInterface},
    compat::ProtocolVersion,
    error::A2aError,
    model::{
        AgentCapabilities, AgentCard, AgentExtension, AgentInterface, ExtensionUri, Message,
        PROTOCOL_BINDING_GRPC, PROTOCOL_BINDING_HTTP_JSON, PROTOCOL_BINDING_JSONRPC, SecretString,
        SendMessageRequest, SendMessageResponse, TaskState, TenantId, Timestamp,
    },
    net_policy::{
        NetPolicy, RedirectMode, StaticDnsResolver, UrlPurpose, enforce_required_extensions,
        negotiate_a2a_version_headers, parse_a2a_extensions_headers,
    },
    runtime::{
        A2aExecutor, CallerIdentity, ExecutionContext, ExecutionOutcome, RuntimeLimits,
        TaskEventSink, TaskRuntime,
    },
    server::{A2aServer, A2aServerConfig},
    signing::{Jwks, KeyStore, PrivateSigningKey},
    transport::{PinnedHttpClient, TransportRequest},
};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use tokio::net::TcpListener;

#[tokio::test]
async fn ssrf_guard_blocks_loopback_private_cgnat_metadata_ula_and_ipv6_bypass_encodings() {
    let strict = NetPolicy::strict();

    // Non-HTTPS, userinfo, and literal blocked IPv4/IPv6 addresses fail closed.
    let blocked_urls = [
        "http://example.com/a2a",
        "https://user:secret@example.com/a2a",
        "ftp://example.com/a2a",
        "https://127.0.0.1/a2a",
        "https://[::1]/a2a",
        "https://localhost/a2a",
        "https://sub.localhost/a2a",
        "https://10.0.0.1/a2a",
        "https://172.16.4.5/a2a",
        "https://192.168.1.10/a2a",
        "https://100.64.0.1/a2a",
        "https://169.254.169.254/latest/meta-data",
        "https://[fe80::1]/a2a",
        "https://[fc00::1]/a2a",
        "https://[fd12:3456::1]/a2a",
        "https://0.0.0.0/a2a",
        "https://[::]/a2a",
        "https://224.0.0.1/a2a",
        "https://[::ffff:127.0.0.1]/a2a",
        "https://[::ffff:169.254.169.254]/a2a",
        "https://[64:ff9b::10.0.0.1]/a2a",
        "https://[2002:0a00:0001::1]/a2a",
        "https://[2001:0000:4136:e378::1]/a2a",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://printer.local/a2a",
    ];
    for url in blocked_urls {
        assert!(
            strict.validate_endpoint_url(url).await.is_err(),
            "strict NetPolicy must reject {url}"
        );
        assert!(
            strict.validate_webhook_url(url).await.is_err(),
            "strict NetPolicy must reject webhook {url}"
        );
        assert!(
            strict.validate_jku_url(url).await.is_err(),
            "strict NetPolicy must reject jku {url}"
        );
        assert!(
            strict.validate_oauth_metadata_url(url).await.is_err(),
            "strict NetPolicy must reject OAuth metadata {url}"
        );
    }

    // Dual-record DNS smuggling a private IP alongside a public IP fails closed.
    let resolver = StaticDnsResolver::new()
        .with_record(
            "dual.example.com",
            vec![
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            ],
        )
        .with_record(
            "public.example.com",
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
        )
        .with_record(
            "mapped-v6.example.com",
            vec![IpAddr::V6("::ffff:127.0.0.1".parse::<Ipv6Addr>().unwrap())],
        );
    let pinned_policy = NetPolicy::strict().with_resolver(Arc::new(resolver));
    assert!(
        pinned_policy
            .validate_endpoint_url("https://dual.example.com/rpc")
            .await
            .is_err()
    );
    assert!(
        pinned_policy
            .validate_endpoint_url("https://mapped-v6.example.com/rpc")
            .await
            .is_err()
    );
    let ok = pinned_policy
        .validate_endpoint_url("https://public.example.com/rpc?apiKey=topsecret")
        .await
        .unwrap();
    assert_eq!(
        ok.pinned_addrs,
        vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            443
        )]
    );
    assert!(!ok.redacted_url().contains("topsecret"));

    // Explicit test-only loopback policy permits direct loopback ONLY, still blocking private,
    // metadata, CGNAT, ULA, and IPv4-mapped loopback bypasses.
    let loopback_policy = NetPolicy::insecure_loopback_for_tests();
    let lb_ok = loopback_policy
        .validate_endpoint_url("http://127.0.0.1:8080/rpc")
        .await
        .unwrap();
    assert_eq!(lb_ok.port, 8080);
    assert!(
        loopback_policy
            .validate_endpoint_url("http://[::1]:8080/rpc")
            .await
            .is_ok()
    );
    for still_blocked in [
        "https://10.0.0.1/rpc",
        "https://169.254.169.254/rpc",
        "https://100.64.0.1/rpc",
        "https://[fd00::1]/rpc",
        "https://[::ffff:127.0.0.1]/rpc",
        "https://metadata.google.internal/",
    ] {
        assert!(
            loopback_policy
                .validate_endpoint_url(still_blocked)
                .await
                .is_err(),
            "loopback test policy must STILL block {still_blocked}"
        );
    }

    // Redirect policy checks reject DenyAll, HTTPS->HTTP downgrade, and private redirect targets.
    let from = url::Url::parse("https://public.example.com/start").unwrap();
    assert!(
        pinned_policy
            .validate_redirect_target(
                &from,
                "https://public.example.com/next",
                UrlPurpose::A2aEndpoint,
                RedirectMode::DenyAll,
            )
            .await
            .is_err()
    );
    assert!(
        pinned_policy
            .validate_redirect_target(
                &from,
                "http://public.example.com/next",
                UrlPurpose::A2aEndpoint,
                RedirectMode::SameOriginOnly { max_hops: 2 },
            )
            .await
            .is_err()
    );
    assert!(
        pinned_policy
            .validate_redirect_target(
                &from,
                "https://169.254.169.254/meta",
                UrlPurpose::A2aEndpoint,
                RedirectMode::PolicyChecked { max_hops: 2 },
            )
            .await
            .is_err()
    );
}

#[test]
fn a2a_version_and_extensions_headers_enforce_negotiation_and_required_extensions() {
    let supported = [ProtocolVersion::V1_0, ProtocolVersion::V0_3];
    let mut headers = HeaderMap::new();
    headers.insert(HEADER_A2A_VERSION, HeaderValue::from_static("1.0"));
    assert_eq!(
        negotiate_a2a_version_headers(&headers, &supported, ProtocolVersion::V1_0).unwrap(),
        ProtocolVersion::V1_0
    );

    headers.insert(HEADER_A2A_VERSION, HeaderValue::from_static("0.3"));
    assert_eq!(
        negotiate_a2a_version_headers(&headers, &supported, ProtocolVersion::V1_0).unwrap(),
        ProtocolVersion::V0_3
    );

    headers.insert(HEADER_A2A_VERSION, HeaderValue::from_static("2.0"));
    let err =
        negotiate_a2a_version_headers(&headers, &supported, ProtocolVersion::V1_0).unwrap_err();
    assert_eq!(err.jsonrpc_code(), -32_009);

    let req_ext = ExtensionUri::new("https://oms.example.com/ext/audit/v1").unwrap();
    let opt_ext = ExtensionUri::new("https://oms.example.com/ext/trace/v1").unwrap();
    let card = AgentCard {
        name: "Ext Agent".to_owned(),
        description: "Requires audit extension".to_owned(),
        supported_interfaces: Vec::new(),
        provider: None,
        version: "1.0.0".to_owned(),
        documentation_url: None,
        capabilities: AgentCapabilities {
            streaming: Some(false),
            push_notifications: Some(false),
            extensions: vec![
                AgentExtension {
                    uri: req_ext.clone(),
                    description: None,
                    required: true,
                    params: None,
                },
                AgentExtension {
                    uri: opt_ext.clone(),
                    description: None,
                    required: false,
                    params: None,
                },
            ],
            extended_agent_card: Some(false),
        },
        security_schemes: BTreeMap::new(),
        security_requirements: Vec::new(),
        default_input_modes: vec!["text/plain".to_owned()],
        default_output_modes: vec!["text/plain".to_owned()],
        skills: Vec::new(),
        signatures: Vec::new(),
        icon_url: None,
    };

    let empty_headers = HeaderMap::new();
    let missing_err = enforce_required_extensions(
        &card,
        &parse_a2a_extensions_headers(&empty_headers).unwrap(),
    )
    .unwrap_err();
    assert_eq!(missing_err.jsonrpc_code(), -32_008);

    let mut ext_headers = HeaderMap::new();
    ext_headers.insert(
        HEADER_A2A_EXTENSIONS,
        HeaderValue::from_str(&format!("{}, {}", req_ext.as_str(), opt_ext.as_str())).unwrap(),
    );
    let parsed = parse_a2a_extensions_headers(&ext_headers).unwrap();
    assert_eq!(parsed.len(), 2);
    enforce_required_extensions(&card, &parsed).unwrap();
}

#[tokio::test]
async fn outbound_oauth2_client_credentials_pkce_device_code_oidc_and_secret_redaction_work() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let device_polls = Arc::new(AtomicUsize::new(0));
    let client_cred_hits = Arc::new(AtomicUsize::new(0));

    let base_srv = base.clone();
    let polls_srv = Arc::clone(&device_polls);
    let cc_srv = Arc::clone(&client_cred_hits);

    let server_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let base_c = base_srv.clone();
            let polls_c = Arc::clone(&polls_srv);
            let cc_c = Arc::clone(&cc_srv);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let base_r = base_c.clone();
                    let polls_r = Arc::clone(&polls_c);
                    let cc_r = Arc::clone(&cc_c);
                    async move {
                        let path = req.uri().path().to_owned();
                        let body = req
                            .into_body()
                            .collect()
                            .await
                            .map_or_default(http_body_util::Collected::to_bytes);
                        let body_str = String::from_utf8_lossy(&body).into_owned();
                        let (status, json) = match path.as_str() {
                            "/.well-known/openid-configuration" => (
                                StatusCode::OK,
                                serde_json::json!({
                                    "issuer": base_r,
                                    "authorization_endpoint": format!("{base_r}/authorize"),
                                    "token_endpoint": format!("{base_r}/token"),
                                    "device_authorization_endpoint": format!("{base_r}/device"),
                                    "jwks_uri": format!("{base_r}/jwks.json"),
                                    "code_challenge_methods_supported": ["S256"]
                                }),
                            ),
                            "/device" => (
                                StatusCode::OK,
                                serde_json::json!({
                                    "device_code": "dev-secret-code-123",
                                    "user_code": "ABCD-EFGH",
                                    "verification_uri": format!("{base_r}/verify"),
                                    "expires_in": 60,
                                    "interval": 1
                                }),
                            ),
                            "/token" => {
                                if body_str.contains("grant_type=client_credentials") {
                                    cc_r.fetch_add(1, Ordering::SeqCst);
                                    (
                                        StatusCode::OK,
                                        serde_json::json!({
                                            "access_token": "cc-access-token-secret",
                                            "token_type": "Bearer",
                                            "expires_in": 3600
                                        }),
                                    )
                                } else if body_str.contains("grant_type=authorization_code") {
                                    assert!(body_str.contains("code_verifier="));
                                    (
                                        StatusCode::OK,
                                        serde_json::json!({
                                            "access_token": "pkce-access-token-secret",
                                            "refresh_token": "pkce-refresh-token-secret",
                                            "token_type": "Bearer",
                                            "expires_in": 300
                                        }),
                                    )
                                } else if body_str.contains("grant_type=refresh_token") {
                                    (
                                        StatusCode::OK,
                                        serde_json::json!({
                                            "access_token": "refreshed-access-token",
                                            "token_type": "Bearer",
                                            "expires_in": 300
                                        }),
                                    )
                                } else if body_str.contains("device_code") {
                                    let count = polls_r.fetch_add(1, Ordering::SeqCst);
                                    if count == 0 {
                                        (
                                            StatusCode::BAD_REQUEST,
                                            serde_json::json!({"error": "authorization_pending"}),
                                        )
                                    } else {
                                        (
                                            StatusCode::OK,
                                            serde_json::json!({
                                                "access_token": "device-access-token-secret",
                                                "token_type": "Bearer",
                                                "expires_in": 600
                                            }),
                                        )
                                    }
                                } else {
                                    (
                                        StatusCode::BAD_REQUEST,
                                        serde_json::json!({"error": "unsupported_grant_type"}),
                                    )
                                }
                            }
                            _ => (
                                StatusCode::NOT_FOUND,
                                serde_json::json!({"error": "not_found"}),
                            ),
                        };
                        let resp = Response::builder()
                            .status(status)
                            .header(header::CONTENT_TYPE, "application/json")
                            .body(Full::new(Bytes::from(serde_json::to_vec(&json).unwrap())))
                            .unwrap();
                        Ok::<_, std::convert::Infallible>(resp)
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

    // 1. OIDC Discovery
    let meta = discover_oauth_metadata(
        &http_client,
        &format!("{base}/.well-known/openid-configuration"),
    )
    .await
    .unwrap();
    assert_eq!(meta.issuer, base);
    assert_eq!(
        meta.token_endpoint.as_deref(),
        Some(format!("{base}/token").as_str())
    );

    // 2. OAuth2 Client Credentials with token caching + Debug redaction
    let cc = Arc::new(OAuth2ClientCredentialsProvider::new(
        meta.token_endpoint.clone().unwrap(),
        "oms-client",
        SecretString::new("super-secret-client-secret"),
        vec!["a2a:read".to_owned()],
    ));
    assert!(!format!("{cc:?}").contains("super-secret-client-secret"));
    let tok1 = cc.access_token(&http_client).await.unwrap();
    let tok2 = cc.access_token(&http_client).await.unwrap();
    assert_eq!(tok1.expose_secret(), "cc-access-token-secret");
    assert_eq!(tok2.expose_secret(), "cc-access-token-secret");
    assert_eq!(client_cred_hits.load(Ordering::SeqCst), 1);

    // 3. OAuth2 Authorization Code + PKCE (RFC 7636) + Refresh Token
    let auth_code_cfg = AuthorizationCodeConfig {
        authorization_url: meta.authorization_endpoint.clone().unwrap(),
        token_url: meta.token_endpoint.clone().unwrap(),
        client_id: "oms-pkce-client".to_owned(),
        client_secret: None,
        redirect_uri: "https://client.example.com/cb".to_owned(),
        scopes: vec!["openid".to_owned(), "tasks:write".to_owned()],
    };
    let bundle = build_authorization_code_pkce_request(&http_client, &auth_code_cfg).unwrap();
    assert!(!format!("{bundle:?}").contains(bundle.pkce.code_verifier.expose_secret()));
    assert!(
        bundle
            .authorization_url
            .as_str()
            .contains("code_challenge_method=S256")
    );
    let pkce_tokens = exchange_authorization_code(
        &http_client,
        &auth_code_cfg,
        &SecretString::new("auth-code-xyz"),
        &bundle.pkce,
    )
    .await
    .unwrap();
    assert_eq!(
        pkce_tokens.access_token.expose_secret(),
        "pkce-access-token-secret"
    );
    assert!(!format!("{pkce_tokens:?}").contains("pkce-access-token-secret"));
    let refreshed = exchange_refresh_token(
        &http_client,
        &auth_code_cfg.token_url,
        &auth_code_cfg.client_id,
        None,
        pkce_tokens.refresh_token.as_ref().unwrap(),
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        refreshed.access_token.expose_secret(),
        "refreshed-access-token"
    );

    // 4. OAuth2 Device Code Flow (RFC 8628)
    let dev = start_device_authorization(
        &http_client,
        meta.device_authorization_endpoint.as_deref().unwrap(),
        "oms-cli",
        &["tasks:read".to_owned()],
    )
    .await
    .unwrap();
    assert_eq!(dev.user_code, "ABCD-EFGH");
    assert!(!format!("{dev:?}").contains("dev-secret-code-123"));
    let dev_tok = poll_device_token(
        &http_client,
        meta.token_endpoint.as_deref().unwrap(),
        "oms-cli",
        &dev,
        Duration::from_secs(5),
        Some(Duration::from_millis(20)),
    )
    .await
    .unwrap();
    assert_eq!(
        dev_tok.access_token.expose_secret(),
        "device-access-token-secret"
    );
    assert_eq!(device_polls.load(Ordering::SeqCst), 2);

    // 5. Query API key is never leaked in Debug or transport error strings!
    let query_secret = SecretString::new("query-api-key-never-leak-9999");
    let query_auth = OutboundAuth::ApiKey {
        location: ApiKeyLocation::Query,
        name: "api_key".to_owned(),
        value: query_secret.clone(),
    };
    let mut hdrs = HeaderMap::new();
    let applied = query_auth
        .apply_to_request(&http_client, "http://127.0.0.1:1/unreachable", &mut hdrs)
        .await
        .unwrap();
    assert!(!format!("{applied:?}").contains("query-api-key-never-leak-9999"));
    let secret_refs: Vec<&SecretString> = applied.secrets_to_scrub.iter().collect();
    let err = http_client
        .send_buffered(TransportRequest {
            method: Method::GET,
            url: &applied.url,
            purpose: UrlPurpose::A2aEndpoint,
            headers: hdrs,
            body: Bytes::new(),
            redirect_mode: Some(RedirectMode::DenyAll),
            timeout: Some(Duration::from_secs(1)),
            extra_sensitive_headers: &applied.sensitive_headers,
            secrets_to_scrub: &secret_refs,
        })
        .await
        .unwrap_err();
    assert!(
        !err.to_string().contains("query-api-key-never-leak-9999"),
        "query API key leaked in error: {err}"
    );

    server_task.abort();
}

#[tokio::test]
async fn inbound_authenticators_verify_api_key_bearer_basic_jwt_jwks_and_rate_limiting() {
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 44_444);
    let tenant = TenantId::new("acme").unwrap();
    let id_api =
        CallerIdentity::new("api-user", Some(tenant.clone()), ["tasks:read"], "ApiKey").unwrap();
    let id_bearer =
        CallerIdentity::new("bearer-user", Some(tenant.clone()), ["tasks:*"], "Bearer").unwrap();
    let id_basic = CallerIdentity::new("basic-user", None, ["tasks:read"], "Basic").unwrap();

    // API Key (Header + Query + Cookie)
    let api_hdr = ApiKeyAuthenticator::new(ApiKeyLocation::Header, "X-API-Key")
        .unwrap()
        .with_key(SecretString::new("secret-api-1"), id_api.clone());
    let mut hdrs = HeaderMap::new();
    hdrs.insert("x-api-key", HeaderValue::from_static("secret-api-1"));
    let ctx = AuthContext {
        headers: &hdrs,
        query: None,
        client_cert: None,
        remote_addr: remote,
    };
    assert_eq!(api_hdr.authenticate(&ctx).await.unwrap(), id_api);

    let api_query = ApiKeyAuthenticator::new(ApiKeyLocation::Query, "key")
        .unwrap()
        .with_key(SecretString::new("q-secret"), id_api.clone());
    let q_ctx = AuthContext {
        headers: &HeaderMap::new(),
        query: Some("foo=1&key=q-secret"),
        client_cert: None,
        remote_addr: remote,
    };
    assert_eq!(api_query.authenticate(&q_ctx).await.unwrap(), id_api);

    let api_cookie = ApiKeyAuthenticator::new(ApiKeyLocation::Cookie, "a2a_key")
        .unwrap()
        .with_key(SecretString::new("c-secret"), id_api.clone());
    let mut c_hdrs = HeaderMap::new();
    c_hdrs.insert(
        header::COOKIE,
        HeaderValue::from_static("sid=1; a2a_key=c-secret"),
    );
    let c_ctx = AuthContext {
        headers: &c_hdrs,
        query: None,
        client_cert: None,
        remote_addr: remote,
    };
    assert_eq!(api_cookie.authenticate(&c_ctx).await.unwrap(), id_api);

    // Bearer + Basic + Composite
    let bearer_auth = BearerTokenAuthenticator::default()
        .with_token(SecretString::new("tok-abc"), id_bearer.clone());
    let basic_auth = BasicAuthAuthenticator::new("a2a").with_user(
        "alice",
        SecretString::new("hunter2"),
        id_basic.clone(),
    );
    let composite = CompositeAuthenticator::new(vec![Arc::new(bearer_auth), Arc::new(basic_auth)]);

    let mut b_hdrs = HeaderMap::new();
    b_hdrs.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer tok-abc"),
    );
    assert_eq!(
        composite
            .authenticate(&AuthContext {
                headers: &b_hdrs,
                query: None,
                client_cert: None,
                remote_addr: remote,
            })
            .await
            .unwrap(),
        id_bearer
    );

    let mut basic_hdrs = HeaderMap::new();
    basic_hdrs.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Basic {}", STANDARD.encode("alice:hunter2"))).unwrap(),
    );
    assert_eq!(
        composite
            .authenticate(&AuthContext {
                headers: &basic_hdrs,
                query: None,
                client_cert: None,
                remote_addr: remote,
            })
            .await
            .unwrap(),
        id_basic
    );

    // JWT (EdDSA & ES256 static + remote JWKS)
    let ed25519_signer = PrivateSigningKey::from_ed25519_seed("jwt-ed-1", [7_u8; 32]).unwrap();
    let p256_signer = PrivateSigningKey::from_p256_bytes("jwt-es-1", [9_u8; 32]).unwrap();
    let mut store = KeyStore::new();
    store.insert_key("jwt-ed-1", ed25519_signer.public_key());
    store.insert_key("jwt-es-1", p256_signer.public_key());
    let jwks = store.to_jwks().unwrap();

    let now = Timestamp::now_utc().seconds();
    let claims = serde_json::json!({
        "sub": "svc-agent-42",
        "iss": "https://idp.example.com",
        "aud": "oms-a2a",
        "tenant": "acme",
        "scope": "tasks:read tasks:write",
        "nbf": now - 10,
        "exp": now + 300,
    });
    let ed25519_jwt = sign_compact_jwt(&ed25519_signer, &claims).unwrap();
    let p256_jwt = sign_compact_jwt(&p256_signer, &claims).unwrap();

    let jwt_auth = JwtAuthenticator::from_key_store(
        store,
        JwtValidationConfig {
            expected_issuer: Some("https://idp.example.com".to_owned()),
            expected_audience: Some("oms-a2a".to_owned()),
            ..JwtValidationConfig::default()
        },
    );

    for jwt in [&ed25519_jwt, &p256_jwt] {
        let mut j_hdrs = HeaderMap::new();
        j_hdrs.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", jwt.expose_secret())).unwrap(),
        );
        let caller = jwt_auth
            .authenticate(&AuthContext {
                headers: &j_hdrs,
                query: None,
                client_cert: None,
                remote_addr: remote,
            })
            .await
            .unwrap();
        assert_eq!(caller.principal(), "svc-agent-42");
        assert_eq!(caller.tenant().map(TenantId::as_str), Some("acme"));
        assert!(caller.has_scope("tasks:write"));
    }

    // Expired JWT rejected!
    let expired_jwt = sign_compact_jwt(
        &ed25519_signer,
        &serde_json::json!({
            "sub": "svc-agent-42",
            "iss": "https://idp.example.com",
            "aud": "oms-a2a",
            "exp": now - 600,
        }),
    )
    .unwrap();
    let mut exp_hdrs = HeaderMap::new();
    exp_hdrs.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", expired_jwt.expose_secret())).unwrap(),
    );
    assert!(matches!(
        jwt_auth
            .authenticate(&AuthContext {
                headers: &exp_hdrs,
                query: None,
                client_cert: None,
                remote_addr: remote,
            })
            .await,
        Err(A2aError::Unauthenticated { .. })
    ));

    // Remote JWKS fetch test over loopback
    let jwks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let jwks_addr = jwks_listener.local_addr().unwrap();
    let jwks_body = serde_json::to_vec(&jwks).unwrap();
    let jwks_task = tokio::spawn(async move {
        let (stream, _) = jwks_listener.accept().await.unwrap();
        let io = TokioIo::new(stream);
        let svc = service_fn(move |_req: Request<Incoming>| {
            let body = jwks_body.clone();
            async move {
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Full::new(Bytes::from(body)))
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

    let remote_jwt_auth = JwtAuthenticator::from_remote_jwks(
        RemoteJwksSource {
            jwks_url: format!("http://{jwks_addr}/jwks.json"),
            http_client: PinnedHttpClient::new(
                NetPolicy::insecure_loopback_for_tests(),
                &TlsClientConfig::default(),
            )
            .unwrap(),
            cache_ttl: Duration::from_secs(60),
        },
        JwtValidationConfig {
            expected_issuer: Some("https://idp.example.com".to_owned()),
            expected_audience: Some("oms-a2a".to_owned()),
            ..JwtValidationConfig::default()
        },
    );
    let mut r_hdrs = HeaderMap::new();
    r_hdrs.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", ed25519_jwt.expose_secret())).unwrap(),
    );
    let remote_caller = remote_jwt_auth
        .authenticate(&AuthContext {
            headers: &r_hdrs,
            query: None,
            client_cert: None,
            remote_addr: remote,
        })
        .await
        .unwrap();
    assert_eq!(remote_caller.principal(), "svc-agent-42");
    jwks_task.abort();

    // Token-bucket rate limiter allows burst then returns RateLimited with retry_after_secs.
    let limiter = TokenBucketRateLimiter::new(2, 0.5);
    limiter.check_and_consume("caller-a").unwrap();
    limiter.check_and_consume("caller-a").unwrap();
    let rate_err = limiter.check_and_consume("caller-a").unwrap_err();
    assert!(matches!(
        rate_err,
        A2aError::RateLimited {
            retry_after_secs: Some(secs),
            ..
        } if secs >= 1
    ));
}

struct IdentityEchoExecutor;

#[async_trait]
impl A2aExecutor for IdentityEchoExecutor {
    async fn execute(
        &self,
        ctx: ExecutionContext,
        sink: TaskEventSink,
    ) -> Result<ExecutionOutcome, A2aError> {
        sink.update_status(TaskState::Working, None, None)?;
        let reply = format!("hello {}", ctx.caller.principal());
        sink.update_status(TaskState::Completed, Some(Message::agent_text(reply)), None)?;
        Ok(ExecutionOutcome::TaskUpdated)
    }
}

#[tokio::test]
async fn tls13_and_mutual_tls_handshake_hsts_and_client_cert_identity_work_across_bindings() {
    // Generate self-signed CA + server cert (SAN 127.0.0.1) + mTLS client cert (URI SAN).
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "OMS A2A Test CA");
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = Issuer::new(ca_params, ca_key);

    let mut srv_params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    srv_params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

    let mut cli_params = CertificateParams::default();
    let mut cli_dn = DistinguishedName::new();
    cli_dn.push(DnType::CommonName, "oms-mtls-agent");
    cli_params.distinguished_name = cli_dn;
    cli_params.subject_alt_names.push(SanType::URI(
        "spiffe://oms.local/agent/alpha".try_into().unwrap(),
    ));
    cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cli_key = KeyPair::generate().unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &ca_issuer).unwrap();

    let ca_pem = ca_cert.pem();
    let tls_server =
        TlsServerConfig::new(srv_cert.pem(), SecretString::new(srv_key.serialize_pem()))
            .with_client_ca(ca_pem.clone(), ClientAuthMode::Required);

    let card = AgentCard {
        name: "mTLS Agent".to_owned(),
        description: "Requires TLS 1.3 + mTLS".to_owned(),
        supported_interfaces: vec![
            AgentInterface {
                url: "https://127.0.0.1:1/rpc".to_owned(),
                protocol_binding: PROTOCOL_BINDING_JSONRPC.to_owned(),
                tenant: None,
                protocol_version: "1.0".to_owned(),
            },
            AgentInterface {
                url: "https://127.0.0.1:1".to_owned(),
                protocol_binding: PROTOCOL_BINDING_HTTP_JSON.to_owned(),
                tenant: None,
                protocol_version: "1.0".to_owned(),
            },
            AgentInterface {
                url: "https://127.0.0.1:1".to_owned(),
                protocol_binding: PROTOCOL_BINDING_GRPC.to_owned(),
                tenant: None,
                protocol_version: "1.0".to_owned(),
            },
        ],
        provider: None,
        version: "1.0.0".to_owned(),
        documentation_url: None,
        capabilities: AgentCapabilities {
            streaming: Some(true),
            push_notifications: Some(false),
            extensions: Vec::new(),
            extended_agent_card: Some(false),
        },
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
        Arc::new(IdentityEchoExecutor),
        RuntimeLimits::default(),
    ));
    let auth = Arc::new(MtlsAuthenticator::any_verified_client());
    let server = A2aServer::new(
        runtime,
        auth,
        None,
        A2aServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tls: Some(tls_server),
            jwks: Some(Jwks::default()),
            net_policy: NetPolicy::insecure_loopback_for_tests(),
            ..A2aServerConfig::default()
        },
    )
    .unwrap()
    .bind_and_spawn()
    .await
    .unwrap();
    let base_url = server.base_url();
    assert!(base_url.starts_with("https://"));

    // Client WITH valid mTLS client cert succeeds over JSON-RPC, REST, AND gRPC over TLS 1.3!
    let mtls_client = A2aClient::new(A2aClientConfig {
        net_policy: NetPolicy::insecure_loopback_for_tests(),
        tls: TlsClientConfig::default()
            .with_extra_root_ca_pem(ca_pem.clone())
            .with_client_identity(cli_cert.pem(), SecretString::new(cli_key.serialize_pem()))
            .with_tls13_only(),
        ..A2aClientConfig::default()
    })
    .unwrap();

    // Check HSTS header on HTTPS discovery response.
    let raw_disc = mtls_client
        .http_client()
        .send_buffered(TransportRequest {
            method: Method::GET,
            url: &format!("{base_url}/.well-known/agent-card.json"),
            purpose: UrlPurpose::A2aEndpoint,
            headers: HeaderMap::new(),
            body: Bytes::new(),
            redirect_mode: Some(RedirectMode::DenyAll),
            timeout: None,
            extra_sensitive_headers: &[],
            secrets_to_scrub: &[],
        })
        .await
        .unwrap();
    assert_eq!(raw_disc.status, StatusCode::OK);
    assert!(
        raw_disc
            .headers
            .contains_key(header::STRICT_TRANSPORT_SECURITY)
    );

    for (binding, url) in [
        (ProtocolBinding::JsonRpc, format!("{base_url}/rpc")),
        (ProtocolBinding::HttpJson, base_url.clone()),
        (ProtocolBinding::Grpc, base_url.clone()),
    ] {
        let iface = SelectedInterface {
            url,
            binding,
            tenant: None,
            protocol_version: ProtocolVersion::V1_0,
        };
        let resp = mtls_client
            .send_message(
                &iface,
                SendMessageRequest {
                    tenant: None,
                    message: Message::user_text("ping over mTLS"),
                    configuration: None,
                    metadata: None,
                },
            )
            .await
            .unwrap();
        let SendMessageResponse::Task(task) = resp else {
            panic!("expected task response");
        };
        assert_eq!(task.status.state, TaskState::Completed);
        let msg = task.status.message.unwrap();
        assert_eq!(
            format!("{:?}", msg.parts[0].content),
            "Text(\"hello spiffe://oms.local/agent/alpha\")"
        );
    }

    // Client WITHOUT mTLS client cert is rejected at TLS handshake!
    let no_cert_client = A2aClient::new(A2aClientConfig {
        net_policy: NetPolicy::insecure_loopback_for_tests(),
        tls: TlsClientConfig::default()
            .with_extra_root_ca_pem(ca_pem)
            .with_tls13_only(),
        ..A2aClientConfig::default()
    })
    .unwrap();
    let res = no_cert_client.discover(&base_url).await;
    assert!(
        res.is_err(),
        "mTLS server must reject client without certificate"
    );

    server.shutdown();
}
