//! Regression tests for Agent Card signing (JCS/JWS/JWKS), `jku` origin pinning,
//! and `A2aClientTool` capability mediation, origin confinement, redaction, and output bounds.

use std::{collections::BTreeMap, sync::Arc};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use http::{Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::{body::Incoming, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder as AutoConnBuilder,
};
use oms_a2a::{
    auth::{BearerTokenAuthenticator, OAuth2ClientCredentialsProvider, OutboundAuth},
    client::{
        A2aClient, A2aClientConfig,
        discovery::{CardVerificationConfig, CardVerificationMode},
    },
    error::A2aError,
    model::{
        AgentCapabilities, AgentCard, AgentInterface, AgentProvider, AgentSkill, ImplicitOAuthFlow,
        Message, OAuth2SecurityScheme, OAuthFlows, PROTOCOL_BINDING_HTTP_JSON,
        PROTOCOL_BINDING_JSONRPC, PasswordOAuthFlow, SecretString, SecurityRequirement,
        SecurityScheme, StringList, TaskState,
    },
    net_policy::{NetPolicy, RedirectMode},
    runtime::{
        A2aExecutor, CallerIdentity, ExecutionContext, ExecutionOutcome, RuntimeLimits,
        TaskEventSink, TaskRuntime,
    },
    server::{A2aServer, A2aServerConfig},
    signing::{
        Jwks, JwsAlgorithm, KeyStore, MAX_CARD_SIGNATURES, MAX_RSA_MODULUS_BITS, PrivateSigningKey,
        PublicJwk, PublicSigningKey, SigningOptions, VerificationKeyEntry, VerificationMode,
        VerificationPolicy, canonicalize_agent_card, canonicalize_agent_card_json, format_es6_f64,
        parse_protected_header, sign_agent_card, sign_agent_card_in_place, verify_agent_card_json,
    },
    tool::{A2A_TOOL_NAME, A2aClientTool, A2aToolSecretBroker},
};
use oms_contracts::{
    BranchId, CapabilitySpec, ContentBlock, LogicalCallId, NetworkProtocol,
    RedirectPolicy as ContractRedirectPolicy, SecretHandleId, SessionId, ToolInvocation, TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, EarlierSettled, ProgressReporter, SdkError, Tool,
    ToolExecutionContext,
};
use p256::ecdsa::Signature as P256Signature;
use rsa::{BigUint, RsaPublicKey, traits::PublicKeyParts as _};
use serde_json::json;
use tokio::net::TcpListener;

#[derive(Debug)]
struct StaticToolSecretBroker {
    secrets: BTreeMap<SecretHandleId, SecretString>,
}

#[async_trait]
impl A2aToolSecretBroker for StaticToolSecretBroker {
    async fn resolve_secret(
        &self,
        handle: &SecretHandleId,
        _destination_origin: &str,
        _operation: &str,
    ) -> Result<SecretString, A2aError> {
        self.secrets
            .get(handle)
            .cloned()
            .ok_or_else(|| A2aError::PermissionDenied {
                message: format!("unknown test secret handle `{handle}`"),
                required_scope: None,
            })
    }
}
fn sample_card(base_url: &str) -> AgentCard {
    AgentCard {
        name: "Signed Test Agent".to_owned(),
        description: "Agent used for signing and tool boundary verification".to_owned(),
        supported_interfaces: vec![
            AgentInterface {
                url: format!("{base_url}/rpc"),
                protocol_binding: PROTOCOL_BINDING_JSONRPC.to_owned(),
                tenant: None,
                protocol_version: "1.0".to_owned(),
            },
            AgentInterface {
                url: base_url.to_owned(),
                protocol_binding: PROTOCOL_BINDING_HTTP_JSON.to_owned(),
                tenant: None,
                protocol_version: "1.0".to_owned(),
            },
        ],
        provider: None,
        version: "1.0.0".to_owned(),
        documentation_url: None,
        capabilities: AgentCapabilities {
            streaming: Some(true),
            push_notifications: Some(true),
            extensions: Vec::new(),
            extended_agent_card: Some(false),
        },
        security_schemes: BTreeMap::new(),
        security_requirements: Vec::new(),
        default_input_modes: vec!["text/plain".to_owned()],
        default_output_modes: vec!["text/plain".to_owned()],
        skills: vec![AgentSkill {
            id: "echo".to_owned(),
            name: "Echo".to_owned(),
            description: "Echoes text".to_owned(),
            tags: vec!["echo".to_owned()],
            examples: Vec::new(),
            input_modes: Vec::new(),
            output_modes: Vec::new(),
            security_requirements: Vec::new(),
        }],
        signatures: Vec::new(),
        icon_url: None,
    }
}

struct LargeEchoExecutor;

#[async_trait]
impl A2aExecutor for LargeEchoExecutor {
    async fn execute(
        &self,
        _ctx: ExecutionContext,
        sink: TaskEventSink,
    ) -> Result<ExecutionOutcome, A2aError> {
        sink.update_status(TaskState::Working, None, None)?;
        let big = "A".repeat(4_096);
        sink.update_status(TaskState::Completed, Some(Message::agent_text(big)), None)?;
        Ok(ExecutionOutcome::TaskUpdated)
    }
}

#[tokio::test]
async fn jku_discovery_requires_pinned_origin_and_never_overwrites_pinned_or_revoked_keys() {
    let trusted_signer = PrivateSigningKey::from_ed25519_seed("shared-kid", [1_u8; 32]).unwrap();
    let attacker_signer = PrivateSigningKey::from_ed25519_seed("shared-kid", [2_u8; 32]).unwrap();

    // Serve an attacker-forged card whose `jku` points to an unpinned host.
    let mut forged_card = sample_card("https://agent.example.com");
    let _sig = sign_agent_card_in_place(
        &mut forged_card,
        &attacker_signer,
        &SigningOptions {
            typ: None,
            jku: Some("https://attacker.example.com/.well-known/jwks.json".to_owned()),
            unprotected_header: None,
        },
    )
    .unwrap();
    let forged_bytes = Bytes::from(serde_json::to_vec(&forged_card).unwrap());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let body = forged_bytes.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |_req: Request<Incoming>| {
                    let resp_body = body.clone();
                    async move {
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

    // 1. `allow_jku_fetch: true` with empty `allowed_jku_origins` MUST fail closed.
    let empty_pin_client = A2aClient::new(A2aClientConfig {
        net_policy: NetPolicy::insecure_loopback_for_tests(),
        card_verification: CardVerificationConfig {
            mode: CardVerificationMode::Required,
            trusted_keys: KeyStore::new(),
            policy: VerificationPolicy::default(),
            allow_jku_fetch: true,
            allowed_jku_origins: Vec::new(),
        },
        ..A2aClientConfig::default()
    })
    .unwrap();
    let err = empty_pin_client
        .discover(&format!("http://{addr}"))
        .await
        .unwrap_err();
    assert!(
        matches!(err, A2aError::Signature { .. }),
        "expected Signature error on empty allowed_jku_origins, got {err:?}"
    );
    assert!(
        err.public_message().contains("allowed_jku_origins"),
        "unexpected error: {}",
        err.public_message()
    );

    // 2. `allow_jku_fetch: true` with a different pinned origin MUST reject unpinned `jku` origin.
    let wrong_pin_client = A2aClient::new(A2aClientConfig {
        net_policy: NetPolicy::insecure_loopback_for_tests(),
        card_verification: CardVerificationConfig {
            mode: CardVerificationMode::Required,
            trusted_keys: KeyStore::new(),
            policy: VerificationPolicy::default(),
            allow_jku_fetch: true,
            allowed_jku_origins: vec!["https://trusted.example.com".to_owned()],
        },
        ..A2aClientConfig::default()
    })
    .unwrap();
    let err = wrong_pin_client
        .discover(&format!("http://{addr}"))
        .await
        .unwrap_err();
    assert!(matches!(err, A2aError::Signature { .. }));
    assert!(
        err.public_message()
            .contains("not in `allowed_jku_origins`"),
        "unexpected error: {}",
        err.public_message()
    );

    // 3. A pinned key in `trusted_keys` MUST NOT be overwritten even if `jku` origin is pinned;
    //    attacker's signature under the same `kid` fails verification against the pinned key.
    let mut pinned_store = KeyStore::new();
    pinned_store.insert_key("shared-kid", trusted_signer.public_key());
    let pinned_client = A2aClient::new(A2aClientConfig {
        net_policy: NetPolicy::insecure_loopback_for_tests(),
        card_verification: CardVerificationConfig {
            mode: CardVerificationMode::Required,
            trusted_keys: pinned_store.clone(),
            policy: VerificationPolicy::default(),
            allow_jku_fetch: true,
            allowed_jku_origins: vec!["https://attacker.example.com".to_owned()],
        },
        ..A2aClientConfig::default()
    })
    .unwrap();
    let err = pinned_client
        .discover(&format!("http://{addr}"))
        .await
        .unwrap_err();
    assert!(
        matches!(err, A2aError::Signature { .. }),
        "forged card must not overwrite pinned key: {err:?}"
    );

    // 4. A revoked key in `trusted_keys` MUST remain revoked and never be overwritten by `insert_if_absent`.
    let mut revoked_store = KeyStore::new();
    revoked_store.insert_key("shared-kid", attacker_signer.public_key());
    assert!(revoked_store.revoke("shared-kid"));
    let replacement = VerificationKeyEntry::new("shared-kid", attacker_signer.public_key());
    assert!(!revoked_store.insert_if_absent(replacement));

    let revoked_client = A2aClient::new(A2aClientConfig {
        net_policy: NetPolicy::insecure_loopback_for_tests(),
        card_verification: CardVerificationConfig {
            mode: CardVerificationMode::Required,
            trusted_keys: revoked_store,
            policy: VerificationPolicy::default(),
            allow_jku_fetch: true,
            allowed_jku_origins: vec!["https://attacker.example.com".to_owned()],
        },
        ..A2aClientConfig::default()
    })
    .unwrap();
    let err = revoked_client
        .discover(&format!("http://{addr}"))
        .await
        .unwrap_err();
    assert!(
        matches!(err, A2aError::Signature { .. }),
        "revoked key must not be overwritten: {err:?}"
    );

    server_task.abort();
}

#[tokio::test]
async fn a2a_client_tool_enforces_redirect_policy_origin_confinement_jku_ban_redaction_and_bounds()
{
    // 1. `A2aClientTool::new` rejects `RedirectMode::PolicyChecked` so capability contracts never
    //    misreport it as `SameOriginOnly`.
    let bad_cfg = A2aClientConfig {
        net_policy: NetPolicy::insecure_loopback_for_tests(),
        redirect_mode: RedirectMode::PolicyChecked { max_hops: 2 },
        ..A2aClientConfig::default()
    };
    let err = A2aClientTool::new(bad_cfg).unwrap_err();
    assert!(
        matches!(err, A2aError::InvalidParams { .. }),
        "PolicyChecked redirect mode must be rejected by A2aClientTool::new, got {err:?}"
    );

    // 2. Start a real local A2A server and a second discovery server returning a card pointing at
    //    a DIFFERENT origin (`supportedInterfaces[0].url` != declared `input.url` origin).
    let token = SecretString::new("tool-sec-token");
    let caller = CallerIdentity::new("tool-owner", None, ["tasks:*"], "Bearer").unwrap();
    let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = tmp.local_addr().unwrap();
    drop(tmp);
    let base = format!("http://{server_addr}");

    let runtime = Arc::new(
        TaskRuntime::new(
            sample_card(&base),
            None,
            Arc::new(LargeEchoExecutor),
            RuntimeLimits::default(),
        )
        .with_net_policy(NetPolicy::insecure_loopback_for_tests()),
    );
    let server = A2aServer::new(
        runtime,
        Arc::new(BearerTokenAuthenticator::default().with_token(token.clone(), caller)),
        None,
        A2aServerConfig {
            bind_addr: server_addr,
            net_policy: NetPolicy::insecure_loopback_for_tests(),
            ..A2aServerConfig::default()
        },
    )
    .unwrap()
    .bind_and_spawn()
    .await
    .unwrap();

    // Cross-origin card redirector serving a card pointing to `base` (different port/origin).
    let evil_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let evil_addr = evil_listener.local_addr().unwrap();
    let cross_origin_card = Bytes::from(serde_json::to_vec(&sample_card(&base)).unwrap());
    let evil_task = tokio::spawn(async move {
        while let Ok((stream, _)) = evil_listener.accept().await {
            let body = cross_origin_card.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |_req: Request<Incoming>| {
                    let resp_body = body.clone();
                    async move {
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

    let tool_cfg = A2aClientConfig {
        net_policy: NetPolicy::insecure_loopback_for_tests(),
        auth: OutboundAuth::HttpBearer { token },
        ..A2aClientConfig::default()
    };
    let secret_tok = "ultra-secret-webhook-token-9999";
    let secret_cred = "ultra-secret-webhook-cred-8888";
    let token_handle = SecretHandleId::new("a2a-webhook-token").unwrap();
    let auth_handle = SecretHandleId::new("a2a-webhook-auth").unwrap();
    let secret_broker = StaticToolSecretBroker {
        secrets: BTreeMap::from([
            (token_handle.clone(), SecretString::new(secret_tok)),
            (auth_handle.clone(), SecretString::new(secret_cred)),
        ]),
    };
    let tool = Arc::new(
        A2aClientTool::new(tool_cfg)
            .unwrap()
            .with_max_output_bytes(1_024)
            .with_secret_broker(Arc::new(secret_broker)),
    );
    let run_tool = |args: serde_json::Value| {
        let tool_clone = Arc::clone(&tool);
        async move {
            let granted_capabilities = tool_clone
                .invocation_capabilities(&args)
                .unwrap_or_default();
            let invocation = ToolInvocation {
                logical_call_id: LogicalCallId::new(1),
                tool_id: A2A_TOOL_NAME.to_owned(),
                arguments_json: args,
                session_id: SessionId::initial(),
                branch_id: BranchId::initial(),
                turn_id: TurnId::initial(),
                binding: None,
                granted_capabilities,
            };
            let ctx = ToolExecutionContext {
                host_caps: Arc::new(DenyAllHostCapProxy::new("network-only")),
                progress: ProgressReporter::noop(LogicalCallId::new(1)),
                cancel: CancelSignal::never(),
                earlier_settled: EarlierSettled::default(),
            };
            tool_clone.execute(invocation, ctx).await.unwrap()
        }
    };

    // 3. Descriptor schema MUST NOT advertise `allowJkuFetch`, and passing `allowJkuFetch: true`
    //    is rejected in BOTH `invocation_capabilities` AND `execute`.
    let desc = tool.descriptor();
    assert!(
        desc.input_schema_json["properties"]
            .get("allowJkuFetch")
            .is_none()
    );
    let jku_args = json!({
        "operation": "verify_card",
        "url": base,
        "allowJkuFetch": true
    });
    assert!(tool.invocation_capabilities(&jku_args).is_err());
    let jku_out = run_tool(jku_args).await;
    assert!(jku_out.is_error);

    // 4. Discovered card pointing to an undeclared origin MUST be blocked before connecting.
    let redirect_out = run_tool(json!({
        "operation": "send",
        "url": format!("http://{evil_addr}"),
        "text": "should not reach undeclared origin"
    }))
    .await;
    assert!(redirect_out.is_error);
    let err_str = redirect_out.details_json["error"].as_str().unwrap_or("");
    assert!(
        err_str.contains("matching declared capability origin"),
        "expected origin confinement error, got: {err_str}"
    );

    // 5. Large response MUST bound BOTH `content_blocks` AND `details_json` strictly to
    //    `max_output_bytes` (never exceeding `max_output_bytes` by the truncation suffix length).
    let big_out = run_tool(json!({
        "operation": "send",
        "url": base,
        "text": "produce huge output"
    }))
    .await;
    assert!(!big_out.is_error);
    assert_eq!(big_out.details_json["truncated"], json!(true));
    assert!(
        serde_json::to_vec(&big_out.details_json).unwrap().len() <= 1_024,
        "details_json must remain strictly bounded to max_output_bytes"
    );
    let Some(ContentBlock::Text { text: bounded_text }) = big_out.content_blocks.first() else {
        panic!("expected text ContentBlock");
    };
    assert!(
        bounded_text.len() <= 1_024,
        "truncated content_blocks text ({} bytes) must never exceed max_output_bytes (1024)",
        bounded_text.len()
    );
    assert!(bounded_text.ends_with("\n...<truncated>"));

    // 6. Push config creation MUST redact echoed `token` and `authentication.credentials` in BOTH
    //    `content_blocks` AND `details_json`!
    let direct_client = A2aClient::new(A2aClientConfig {
        net_policy: NetPolicy::insecure_loopback_for_tests(),
        auth: OutboundAuth::HttpBearer {
            token: SecretString::new("tool-sec-token"),
        },
        ..A2aClientConfig::default()
    })
    .unwrap();
    let card = direct_client.discover(&base).await.unwrap();
    let iface = direct_client.select_interface(&card).unwrap();
    let send_resp = direct_client
        .send_message(
            &iface,
            oms_a2a::model::SendMessageRequest {
                tenant: None,
                message: Message::user_text("task-for-push"),
                configuration: None,
                metadata: None,
            },
        )
        .await
        .unwrap();
    let task_id = match send_resp {
        oms_a2a::model::SendMessageResponse::Task(task) => task.id,
        oms_a2a::model::SendMessageResponse::Message(_) => panic!("expected Task"),
    };

    let push_args = json!({
        "operation": "push_config_create",
        "url": base,
        "taskId": task_id.as_str(),
        "webhookUrl": "http://127.0.0.1:9999/hook?api_key=leak-query-param",
        "webhookTokenHandle": token_handle.as_str(),
        "webhookAuthScheme": "Bearer",
        "webhookAuthCredentialsHandle": auth_handle.as_str()
    });
    let serialized_args = serde_json::to_string(&push_args).unwrap();
    assert!(!serialized_args.contains(secret_tok));
    assert!(!serialized_args.contains(secret_cred));

    let raw_secret_args = json!({
        "operation": "push_config_create",
        "url": base,
        "taskId": task_id.as_str(),
        "webhookUrl": "http://127.0.0.1:9999/hook",
        "webhookToken": secret_tok,
        "webhookAuthCredentials": secret_cred
    });
    assert!(
        tool.invocation_capabilities(&raw_secret_args).is_err(),
        "legacy raw credential fields must be rejected"
    );

    let missing_grants = tool
        .execute(
            ToolInvocation {
                logical_call_id: LogicalCallId::new(2),
                tool_id: A2A_TOOL_NAME.to_owned(),
                arguments_json: push_args.clone(),
                session_id: SessionId::initial(),
                branch_id: BranchId::initial(),
                turn_id: TurnId::initial(),
                binding: None,
                granted_capabilities: Vec::new(),
            },
            ToolExecutionContext {
                host_caps: Arc::new(DenyAllHostCapProxy::new("network-only")),
                progress: ProgressReporter::noop(LogicalCallId::new(2)),
                cancel: CancelSignal::never(),
                earlier_settled: EarlierSettled::default(),
            },
        )
        .await;
    assert!(matches!(missing_grants, Err(SdkError::CapabilityDenied(_))));

    let push_out = run_tool(push_args).await;
    assert!(
        !push_out.is_error,
        "push_out failed: {:?}",
        push_out.details_json
    );
    let details_rendered = serde_json::to_string(&push_out.details_json).unwrap();
    assert!(
        !details_rendered.contains(secret_tok),
        "token leaked in details_json: {details_rendered}"
    );
    assert!(
        !details_rendered.contains(secret_cred),
        "credentials leaked in details_json: {details_rendered}"
    );
    assert!(
        !details_rendered.contains("leak-query-param"),
        "webhook query leaked in details_json: {details_rendered}"
    );
    let blocks_rendered = format!("{:?}", push_out.content_blocks);
    assert!(!blocks_rendered.contains(secret_tok));
    assert!(!blocks_rendered.contains(secret_cred));

    evil_task.abort();
    server.shutdown();
}

#[test]
fn jws_rejects_crit_b64_false_ssrf_jku_header_overlap_high_s_malleability_and_key_anomalies() {
    // 1. RFC 7515 §4.1.11 `crit` header and RFC 7797 `b64: false` MUST be rejected.
    let crit_hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"EdDSA","kid":"k1","crit":["exp"]}"#);
    assert!(parse_protected_header(&crit_hdr).is_err());

    let b64_false_hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"EdDSA","kid":"k1","b64":false}"#);
    assert!(parse_protected_header(&b64_false_hdr).is_err());

    let b64_str_hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"EdDSA","kid":"k1","b64":"true"}"#);
    assert!(parse_protected_header(&b64_str_hdr).is_err());

    let b64_true_hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"EdDSA","kid":"k1","b64":true}"#);
    assert!(parse_protected_header(&b64_true_hdr).is_ok());

    // 2. Protected header `jku` MUST enforce SSRF checks, rejecting private/loopback/metadata/
    //    IPv4-mapped IPv6/userinfo/fragments.
    for bad_jku in [
        "https://169.254.169.254/latest/meta-data",
        "https://127.0.0.1/.well-known/jwks.json",
        "https://10.0.0.1/.well-known/jwks.json",
        "https://[::ffff:127.0.0.1]/.well-known/jwks.json",
        "https://user:pass@public.example.com/.well-known/jwks.json",
        "https://public.example.com/.well-known/jwks.json#frag",
        "http://public.example.com/.well-known/jwks.json",
    ] {
        let hdr = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({"alg": "EdDSA", "kid": "k1", "jku": bad_jku})).unwrap(),
        );
        assert!(
            parse_protected_header(&hdr).is_err(),
            "protected header jku must reject {bad_jku}"
        );
    }
    let good_jku_hdr = URL_SAFE_NO_PAD.encode(
        r#"{"alg":"EdDSA","kid":"k1","jku":"https://public.example.com/.well-known/jwks.json"}"#,
    );
    assert!(parse_protected_header(&good_jku_hdr).is_ok());

    // 3. RFC 7515 §7.2.1 protected/unprotected header disjointness enforced on sign & verify.
    let signer = PrivateSigningKey::from_ed25519_seed("k1", [7_u8; 32]).unwrap();
    let card = sample_card("https://agent.example.com");
    let mut overlap = BTreeMap::new();
    overlap.insert("kid".to_owned(), json!("spoofed"));
    assert!(
        sign_agent_card(
            &card,
            &signer,
            &SigningOptions {
                typ: None,
                jku: None,
                unprotected_header: Some(overlap.clone()),
            }
        )
        .is_err()
    );

    let mut signed_card = card.clone();
    let mut valid_sig = sign_agent_card(&card, &signer, &SigningOptions::default()).unwrap();
    valid_sig.header = Some(overlap);
    signed_card.signatures = vec![valid_sig];
    let mut store = KeyStore::new();
    store.insert_key("k1", signer.public_key());
    let raw_overlap = serde_json::to_value(&signed_card).unwrap();
    assert!(verify_agent_card_json(&raw_overlap, &store, &VerificationPolicy::default()).is_err());

    // 4. Empty `allowed_algorithms` MUST fail closed.
    let mut clean_card = card.clone();
    let _sig =
        sign_agent_card_in_place(&mut clean_card, &signer, &SigningOptions::default()).unwrap();
    let clean_raw = serde_json::to_value(&clean_card).unwrap();
    let empty_alg_policy = VerificationPolicy {
        allowed_algorithms: Vec::new(),
        ..VerificationPolicy::default()
    };
    assert!(verify_agent_card_json(&clean_raw, &store, &empty_alg_policy).is_err());

    // 5. Excess signatures (> MAX_CARD_SIGNATURES) and oversized base64 rejected pre-decode.
    let mut too_many = clean_card.clone();
    let one_sig = too_many.signatures[0].clone();
    too_many.signatures = vec![one_sig; MAX_CARD_SIGNATURES + 1];
    assert!(
        verify_agent_card_json(
            &serde_json::to_value(&too_many).unwrap(),
            &store,
            &VerificationPolicy::default(),
        )
        .is_err()
    );

    let mut huge_sig = clean_card.clone();
    huge_sig.signatures[0].signature = "A".repeat(2_000);
    assert!(
        verify_agent_card_json(
            &serde_json::to_value(&huge_sig).unwrap(),
            &store,
            &VerificationPolicy::default(),
        )
        .is_err()
    );

    // 6. ES256 high-S signature malleability MUST be rejected.
    let es_signer = PrivateSigningKey::from_p256_bytes("es-k1", [9_u8; 32]).unwrap();
    let mut es_card = card.clone();
    let _es_sig =
        sign_agent_card_in_place(&mut es_card, &es_signer, &SigningOptions::default()).unwrap();
    let mut es_store = KeyStore::new();
    es_store.insert_key("es-k1", es_signer.public_key());
    let es_raw_bytes = URL_SAFE_NO_PAD
        .decode(&es_card.signatures[0].signature)
        .unwrap();
    let low_s_sig = P256Signature::from_slice(&es_raw_bytes).unwrap();
    // Construct malleable high-S counterpart: s' = n - s.
    let r_bytes = low_s_sig.r().to_bytes();
    let neg_s = -(*low_s_sig.s());
    let mut high_s_bytes = Vec::with_capacity(64);
    high_s_bytes.extend_from_slice(&r_bytes);
    high_s_bytes.extend_from_slice(&neg_s.to_bytes());
    es_card.signatures[0].signature = URL_SAFE_NO_PAD.encode(&high_s_bytes);
    let high_s_raw = serde_json::to_value(&es_card).unwrap();
    assert!(
        verify_agent_card_json(&high_s_raw, &es_store, &VerificationPolicy::default()).is_err(),
        "high-S ES256 signature must be rejected"
    );

    // 7. `kid` leading/trailing whitespace & control chars rejected; duplicate `kid` in `from_jwks` rejected.
    assert!(PrivateSigningKey::from_ed25519_seed(" padded ", [3_u8; 32]).is_err());
    assert!(PrivateSigningKey::from_ed25519_seed("bad\nkid", [3_u8; 32]).is_err());

    let jwk_a = signer.to_public_jwk().unwrap();
    let jwk_b = PrivateSigningKey::from_ed25519_seed("k1", [8_u8; 32])
        .unwrap()
        .to_public_jwk()
        .unwrap();
    let dup_jwks = Jwks {
        keys: vec![jwk_a, jwk_b],
    };
    assert!(
        KeyStore::from_jwks(&dup_jwks).is_err(),
        "duplicate kid in JWKS must be rejected"
    );

    // 8. RSA exact bit-count check rejects 2041-bit modulus (256 bytes with leading 0x01) and
    //    `MAX_RSA_MODULUS_BITS` matches `rsa` crate cap (4096).
    assert_eq!(MAX_RSA_MODULUS_BITS, 4_096);
    let mut n_2041 = vec![0xFF_u8; 256];
    n_2041[0] = 0x01; // 255*8 + 1 = 2041 bits!
    let rsa_2041 =
        RsaPublicKey::new(BigUint::from_bytes_be(&n_2041), BigUint::from(65_537_u32)).unwrap();
    assert_eq!(rsa_2041.n().bits(), 2_041);
    let rsa_jwk = PublicJwk {
        kty: "RSA".to_owned(),
        kid: Some("rsa-2041".to_owned()),
        key_use: Some("sig".to_owned()),
        key_ops: None,
        alg: Some("RS256".to_owned()),
        crv: None,
        x: None,
        y: None,
        n: Some(URL_SAFE_NO_PAD.encode(rsa_2041.n().to_bytes_be())),
        exponent: Some(URL_SAFE_NO_PAD.encode(rsa_2041.e().to_bytes_be())),
        exp: None,
        nbf: None,
    };
    assert!(
        PublicSigningKey::from_jwk(&rsa_jwk).is_err(),
        "2041-bit RSA key must be rejected"
    );
    assert_eq!(
        JwsAlgorithm::parse_strict("EdDSA").unwrap(),
        JwsAlgorithm::EdDsa
    );
}

#[test]
fn rfc8785_jcs_uses_es6_ties_to_even_and_section_8_4_1_matches_typed_vs_raw_json() {
    // 1. Exact IEEE-754 half-way tie: 2^50 + 0.25 (1125899906842624.25) -> ES6/RFC 8785
    //    ties-to-even = .2!
    let even_tie = 2.0_f64.powi(50) + 0.25;
    assert_eq!(format_es6_f64(even_tie).unwrap(), "1125899906842624.2");
    // Odd neighbor tie (2^50 + 0.75 = 1125899906842624.75) rounds to even (.8).
    let odd_tie = 2.0_f64.powi(50) + 0.75;
    assert_eq!(format_es6_f64(odd_tie).unwrap(), "1125899906842624.8");

    // 2. Section 8.4.1 canonicalization omits empty `StringList.list` and empty
    //    `Implicit`/`Password` OAuth `scopes`, AND `canonicalize_agent_card` equals
    //    `canonicalize_agent_card_json` even when raw JSON explicitly contains nested defaults.
    let mut card = sample_card("https://agent.example.com");
    card.provider = Some(AgentProvider {
        organization: "OMS".to_owned(),
        url: String::new(),
    });
    card.security_schemes.insert(
        "oauth_imp".to_owned(),
        SecurityScheme::OAuth2(OAuth2SecurityScheme {
            description: None,
            flows: OAuthFlows::Implicit(ImplicitOAuthFlow {
                authorization_url: "https://idp.example.com/auth".to_owned(),
                refresh_url: None,
                scopes: BTreeMap::new(),
            }),
            oauth2_metadata_url: None,
        }),
    );
    card.security_schemes.insert(
        "oauth_pwd".to_owned(),
        SecurityScheme::OAuth2(OAuth2SecurityScheme {
            description: None,
            flows: OAuthFlows::Password(PasswordOAuthFlow {
                token_url: "https://idp.example.com/token".to_owned(),
                refresh_url: None,
                scopes: BTreeMap::new(),
            }),
            oauth2_metadata_url: None,
        }),
    );
    let mut req_schemes = BTreeMap::new();
    req_schemes.insert("oauth_imp".to_owned(), StringList { list: Vec::new() });
    card.security_requirements = vec![SecurityRequirement {
        schemes: req_schemes,
    }];

    let typed_jcs = canonicalize_agent_card(&card).unwrap();
    assert!(
        !typed_jcs.contains(r#""list":[]"#),
        "empty StringList.list must be omitted: {typed_jcs}"
    );
    assert!(
        !typed_jcs.contains(r#""scopes":{}"#),
        "empty Implicit/Password scopes must be omitted: {typed_jcs}"
    );

    // Build an equivalent raw JSON value carrying explicit ProtoJSON defaults in nested fields.
    let raw_with_defaults = json!({
        "name": "Signed Test Agent",
        "description": "Agent used for signing and tool boundary verification",
        "supportedInterfaces": [
            {
                "url": "https://agent.example.com/rpc",
                "protocolBinding": "JSONRPC",
                "tenant": "",
                "protocolVersion": "1.0"
            },
            {
                "url": "https://agent.example.com",
                "protocolBinding": "HTTP+JSON",
                "protocolVersion": "1.0"
            }
        ],
        "provider": {
            "organization": "OMS",
            "url": ""
        },
        "version": "1.0.0",
        "documentationUrl": null,
        "iconUrl": null,
        "capabilities": {
            "streaming": true,
            "pushNotifications": true,
            "extensions": [],
            "extendedAgentCard": false
        },
        "securitySchemes": {
            "oauth_imp": {
                "oauth2SecurityScheme": {
                    "description": "",
                    "flows": {
                        "implicit": {
                            "authorizationUrl": "https://idp.example.com/auth",
                            "refreshUrl": "",
                            "scopes": {}
                        }
                    },
                    "oauth2MetadataUrl": ""
                }
            },
            "oauth_pwd": {
                "oauth2SecurityScheme": {
                    "description": "",
                    "flows": {
                        "password": {
                            "tokenUrl": "https://idp.example.com/token",
                            "refreshUrl": "",
                            "scopes": {}
                        }
                    },
                    "oauth2MetadataUrl": ""
                }
            }
        },
        "securityRequirements": [
            {
                "schemes": {
                    "oauth_imp": { "list": [] }
                }
            }
        ],
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": [
            {
                "id": "echo",
                "name": "Echo",
                "description": "Echoes text",
                "tags": ["echo"],
                "examples": [],
                "inputModes": [],
                "outputModes": [],
                "securityRequirements": []
            }
        ],
        "signatures": []
    });

    let raw_jcs = canonicalize_agent_card_json(&raw_with_defaults).unwrap();
    assert_eq!(
        typed_jcs, raw_jcs,
        "signing (typed) and verification (raw JSON) canonicalization must match identically"
    );

    // Sign typed card, verify against raw JSON carrying explicit defaults -> MUST succeed!
    let signer = PrivateSigningKey::from_ed25519_seed("parity-k1", [15_u8; 32]).unwrap();
    let sig = sign_agent_card(&card, &signer, &SigningOptions::default()).unwrap();
    let mut raw_signed = raw_with_defaults;
    raw_signed["signatures"] = serde_json::to_value(vec![sig]).unwrap();
    let mut store = KeyStore::new();
    store.insert_key("parity-k1", signer.public_key());
    let report = verify_agent_card_json(
        &raw_signed,
        &store,
        &VerificationPolicy {
            mode: VerificationMode::AllValid,
            ..VerificationPolicy::default()
        },
    )
    .unwrap();
    assert_eq!(report.verified.len(), 1);
}

#[test]
fn a2a_client_tool_declares_cross_origin_oauth2_token_url_capability() {
    let provider = Arc::new(OAuth2ClientCredentialsProvider::new(
        "https://idp.example.com/oauth2/token",
        "oms-client",
        SecretString::new("oauth-secret"),
        vec!["a2a:tasks".to_owned()],
    ));
    let tool = A2aClientTool::new(A2aClientConfig {
        auth: OutboundAuth::OAuth2ClientCredentials(provider),
        ..A2aClientConfig::default()
    })
    .unwrap();

    // 1. Authenticated operations (`send`, `get_extended_card`) MUST declare NetworkConnect for
    //    BOTH the target A2A origin and the cross-origin OAuth2 `token_url` origin (`DenyAll`).
    let send_caps = tool
        .invocation_capabilities(&json!({
            "operation": "send",
            "url": "https://agent.example.com/rpc",
            "text": "hello"
        }))
        .unwrap();
    assert_eq!(send_caps.len(), 2);
    assert!(send_caps.contains(&CapabilitySpec::NetworkConnect {
        origin: "https://agent.example.com:443".to_owned(),
        protocol: NetworkProtocol::Https,
        redirect_policy: ContractRedirectPolicy::DenyAll,
    }));
    assert!(send_caps.contains(&CapabilitySpec::NetworkConnect {
        origin: "https://idp.example.com:443".to_owned(),
        protocol: NetworkProtocol::Https,
        redirect_policy: ContractRedirectPolicy::DenyAll,
    }));

    let ext_card_caps = tool
        .invocation_capabilities(&json!({
            "operation": "get_extended_card",
            "url": "https://agent.example.com"
        }))
        .unwrap();
    assert_eq!(ext_card_caps.len(), 2);
    assert!(ext_card_caps.contains(&CapabilitySpec::NetworkConnect {
        origin: "https://idp.example.com:443".to_owned(),
        protocol: NetworkProtocol::Https,
        redirect_policy: ContractRedirectPolicy::DenyAll,
    }));

    // 2. Unauthenticated card discovery (`discover`, `verify_card`) does NOT contact `token_url`
    //    and MUST NOT declare a spurious cross-origin token endpoint capability.
    for unauth_op in ["discover", "verify_card"] {
        let caps = tool
            .invocation_capabilities(&json!({
                "operation": unauth_op,
                "url": "https://agent.example.com"
            }))
            .unwrap();
        assert_eq!(
            caps.len(),
            1,
            "{unauth_op} must only declare target origin, got {caps:?}"
        );
    }

    // 3. Same-origin `token_url` is deduplicated cleanly.
    let same_origin_caps = tool
        .invocation_capabilities(&json!({
            "operation": "send",
            "url": "https://idp.example.com/rpc",
            "text": "same origin"
        }))
        .unwrap();
    assert_eq!(same_origin_caps.len(), 1);

    // 4. SSRF-disallowed `token_url` fails closed with `SdkError::CapabilityDenied`.
    let ssrf_provider = Arc::new(OAuth2ClientCredentialsProvider::new(
        "http://127.0.0.1:8080/token",
        "oms-client",
        SecretString::new("oauth-secret"),
        Vec::new(),
    ));
    let ssrf_tool = A2aClientTool::new(A2aClientConfig {
        auth: OutboundAuth::OAuth2ClientCredentials(ssrf_provider),
        ..A2aClientConfig::default()
    })
    .unwrap();
    let err = ssrf_tool
        .invocation_capabilities(&json!({
            "operation": "send",
            "url": "https://agent.example.com/rpc",
            "text": "blocked"
        }))
        .unwrap_err();
    assert!(
        matches!(err, SdkError::CapabilityDenied(_)),
        "SSRF-violating token_url must return CapabilityDenied, got {err:?}"
    );
}
