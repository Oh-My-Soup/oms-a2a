# `oms-a2a` — Full-Specification Agent2Agent (A2A) Protocol v1.0.1 + v0.3.0 for OMS

`oms-a2a` connects **OMS agents and `oms-mesh` networks** with external Agent2Agent (A2A) agents
and ecosystems over **all three normative A2A protocol bindings** — **JSON-RPC 2.0**,
**HTTP+JSON/REST**, and **gRPC/HTTP2** — with full A2A v0.3.0 backwards compatibility, RFC 8785
JCS + RFC 7515 JWS Agent Card signing, enterprise authentication (API Key, Bearer/JWT/JWKS, Basic,
OAuth 2.0 + PKCE + Device Code, OIDC Discovery, TLS 1.3 / mTLS), SSRF-safe push notifications,
a fail-closed `oms-mesh` gateway bridge, an `oms_sdk::Tool` (`name: "a2a"`), and the standalone
`oms-a2a` CLI binary.

## Architecture

| Module | Responsibility |
| :--- | :--- |
| [`src/model.rs`](src/model.rs) | Canonical A2A v1.0.1 domain types (`AgentCard`, `Task`, `Message`, `Part`, `Artifact`, `StreamResponse`, security schemes, push configs), exact `ProtoJSON` camelCase & `SCREAMING_SNAKE_CASE` serialization, typed validated IDs, ISO 8601 UTC timestamps, and redacted zeroize-on-drop `SecretString`. |
| [`src/compat.rs`](src/compat.rs) | Bidirectional A2A v0.3.0 <-> v1.0.1 compatibility layer (`Part` `kind` discriminators, lowercase states/roles, legacy `AgentCard`, legacy JSON-RPC method aliases, `A2A-Version` negotiation). |
| [`src/proto.rs`](src/proto.rs) | Canonical `lf.a2a.v1` and `google.protobuf` / `google.rpc` `prost::Message` wire codec with zero external `protoc` dependency. |
| [`src/error.rs`](src/error.rs) | Unified `A2aError` model with exact bidirectional mappings across JSON-RPC 2.0 (`-32700..-32603`, `-32001..-32009`), HTTP+JSON (`google.rpc.Status` + `ErrorInfo`/`BadRequest`), and gRPC (`grpc-status`, `grpc-message`, base64 `grpc-status-details-bin`). |
| [`src/signing.rs`](src/signing.rs) | RFC 8785 JCS canonicalization, A2A Section 8.4.1 field presence filtering, RFC 7517 JWKS key store with expiration & revocation, and RFC 7515 JWS signing/verification (`EdDSA`, `ES256`, `RS256`). |
| [`src/runtime.rs`](src/runtime.rs) | Multi-tenant `TaskRuntime` with fail-closed `CallerIdentity` scoping, `A2aExecutor` async trait, bounded store, `messageId` idempotency, cursor-paginated `ListTasks`, live stream fan-out, cancellation propagation, and `PushNotificationSink` hooks. |
| [`src/net_policy.rs`](src/net_policy.rs) | Fail-closed SSRF guard, DNS resolution with `SocketAddr` pinning (defeating DNS rebinding), redirect validation, `A2A-Version` negotiation, and `A2A-Extensions` required-extension enforcement. |
| [`src/auth.rs`](src/auth.rs) | Outbound client auth (API Key header/query/cookie, Bearer, Basic, OAuth 2.0 Client Credentials, Auth Code + PKCE RFC 7636, Device Code RFC 8628, OIDC Discovery, brokered headers), inbound constant-time verifiers (`subtle`), TLS 1.3/mTLS `rustls` configs, X.509 client cert identity extraction, and bounded token-bucket rate limiting. |
| [`src/transport.rs`](src/transport.rs) | Shared SSRF-pinned `hyper` 1.x HTTP/1.1 + HTTP/2 + `tokio-rustls` client with manual redirect checks and secret scrubbing. |
| [`src/server.rs`](src/server.rs) | Single-listener multi-binding A2A server serving Discovery (`/.well-known/agent-card.json`, optional `/.well-known/agent.json`, optional `/.well-known/jwks.json` with SHA-256 `ETag` + `304`), JSON-RPC 2.0, HTTP+JSON/REST (with & without `/{tenant}`), and gRPC/HTTP2. |
| [`src/client.rs`](src/client.rs) | Multi-binding A2A client with RFC 9111 ETag/Cache-Control discovery caching, v0.3 fallback, strict JWS verification (trusted keys or SSRF-checked `jku`), Section 8.3.2 interface selection & fallback, and unary + streaming support across all 3 bindings. |
| [`src/push.rs`](src/push.rs) | SSRF-safe `PushWebhookSender` (1..=30s timeout, bounded exponential backoff, circuit breaker, `Authorization` + `X-A2A-Notification-Token`) and hardened `PushWebhookReceiver` (constant-time auth/token verification, task allowlist, bounded SHA-256 replay dedupe, rate limiting). |
| [`src/bridge.rs`](src/bridge.rs) | Fail-closed `A2aMeshBridge` (`A2aExecutor`) publishing only explicitly allowlisted mesh skills in isolated guest sessions, `LiveMeshBridgeBackend` for `oms-mesh`, and `ExternalA2aPeerRegistry` outbound federation. |
| [`src/tool.rs`](src/tool.rs) | OMS Slot 3 `oms_sdk::Tool` (`name: "a2a"`) declaring explicit `CapabilitySpec::NetworkConnect` invocation capabilities across all 13 operations. |
| [`src/cli.rs`](src/cli.rs) / [`src/main.rs`](src/main.rs) | Standalone `oms-a2a` binary (`discover`, `verify-card`, `send`, `stream`, `get`, `list`, `cancel`, `subscribe`, `extended-card`, `push-config`, `serve`, `bridge`). |

## Security Boundaries & Guarantees

1. **Zero `unsafe` code**: `#![forbid(unsafe_code)]` across the entire crate and binary.
2. **Fail-closed SSRF & DNS-rebinding defense**:
   - Outbound URLs require HTTPS by default (`NetPolicy::strict()`).
   - Embedded URL userinfo (`user:pass@host`) is unconditionally rejected.
   - Every resolved DNS address is classified before connect; loopback (`127.0.0.0/8`, `::1`),
     RFC 1918 private ranges, CGNAT (`100.64.0.0/10`), link-local/cloud metadata (`169.254.0.0/16`,
     `fe80::/10`), IPv6 ULA (`fc00::/7`), unspecified, multicast, reserved ranges, and
     IPv4-mapped/compatible/NAT64/6to4/Teredo IPv6 bypasses are all rejected.
   - TCP connects directly to the validated pinned `SocketAddr` while TLS verifies the original
     hostname via SNI.
   - Local loopback testing requires explicitly enabling `NetPolicy::insecure_loopback_for_tests()`
     (default `false`), which permits only direct loopback while still blocking all private,
     metadata, CGNAT, ULA, and IPv4-mapped IPv6 bypasses.
3. **Secret Hygiene**:
   - Credentials use `SecretString` (`ZeroizeOnDrop`) with redacted `Debug`/`Display` and
     constant-time comparison (`subtle::ConstantTimeEq`).
   - Query API keys, bearer tokens, Basic credentials, and webhook tokens are stripped on
     cross-origin redirects and scrubbed via `oms-security-runtime` before reaching errors or logs.
   - `A2aClientTool` accepts only opaque `webhookTokenHandle` and
     `webhookAuthCredentialsHandle` values. The host resolves them after an exact,
     origin-bound `SecretUse` grant; raw callback credentials are rejected from tool arguments.
4. **Multi-Tenant Authorization & Extended Agent Card Gating**:
   - Every runtime task operation enforces `(tenant, principal)` ownership before exposing state,
     returning uniform `TaskNotFoundError` without leaking task existence across tenants/callers.
   - `GetExtendedAgentCard` requires non-anonymous authentication (Section 13.3), returning
     `UnsupportedOperationError` when `capabilities.extendedAgentCard != true` and
     `ExtendedAgentCardNotConfiguredError` when declared true without a configured extended card.
5. **Fail-Closed Mesh Gateway Bridge**:
   - `A2aMeshBridge` denies all internal mesh targets by default and unconditionally blocks
     internal admin, policy, token, credential, control-plane, revocation, relay, invite, or
     wildcard targets.
   - Live `oms-mesh` bridging registers a least-privilege guest member holding only
     `MeshCap::INVOKE_TOOL | MeshCap::DISCOVER`.

## Supported Protocol Bindings

| Operation | JSON-RPC 2.0 (v1.0 / v0.3) | HTTP+JSON/REST (with & without `/{tenant}`) | gRPC/HTTP2 (`/lf.a2a.v1.A2AService/...`) |
| :--- | :--- | :--- | :--- |
| Send message | `SendMessage` / `message/send` | `POST /message:send` | `SendMessage` |
| Send streaming | `SendStreamingMessage` / `message/stream` | `POST /message:stream` | `SendStreamingMessage` |
| Get task | `GetTask` / `tasks/get` | `GET /tasks/{id}` | `GetTask` |
| List tasks | `ListTasks` | `GET /tasks` | `ListTasks` |
| Cancel task | `CancelTask` / `tasks/cancel` | `POST /tasks/{id}:cancel` | `CancelTask` |
| Subscribe | `SubscribeToTask` / `tasks/resubscribe` | `POST` or `GET /tasks/{id}:subscribe` | `SubscribeToTask` |
| Create push config | `CreateTaskPushNotificationConfig` / `tasks/pushNotificationConfig/set` | `POST /tasks/{id}/pushNotificationConfigs` | `CreateTaskPushNotificationConfig` |
| Get push config | `GetTaskPushNotificationConfig` / `tasks/pushNotificationConfig/get` | `GET /tasks/{id}/pushNotificationConfigs/{configId}` | `GetTaskPushNotificationConfig` |
| List push configs | `ListTaskPushNotificationConfigs` / `tasks/pushNotificationConfig/list` | `GET /tasks/{id}/pushNotificationConfigs` | `ListTaskPushNotificationConfigs` |
| Delete push config | `DeleteTaskPushNotificationConfig` / `tasks/pushNotificationConfig/delete` | `DELETE /tasks/{id}/pushNotificationConfigs/{configId}` | `DeleteTaskPushNotificationConfig` |
| Extended card | `GetExtendedAgentCard` / `agent/getAuthenticatedExtendedCard` | `GET /extendedAgentCard` | `GetExtendedAgentCard` |

## CLI Usage (`oms-a2a`)

```bash
# Discover an Agent Card (with strict JWS verification against JWKS)
oms-a2a discover --url https://agent.example.com --jwks-file trusted-jwks.json

# Send a message (auto-selects interface from supportedInterfaces)
OMS_A2A_BEARER_TOKEN="..." oms-a2a send --url https://agent.example.com --text "Summarize status"

# Stream real-time updates over JSON-RPC, HTTP+JSON, or gRPC
OMS_A2A_BEARER_TOKEN="..." oms-a2a stream --url https://agent.example.com --binding grpc --text "Analyze"

# Start a multi-binding TLS 1.3 A2A server
OMS_A2A_SERVER_BEARER="..." oms-a2a serve --bind 127.0.0.1:8443 --tls-cert server.pem --tls-key server.key --sign-card

# Start a fail-closed External-Network <-> OMS Mesh bridge
OMS_A2A_BRIDGE_BEARER="..." oms-a2a bridge --bind 127.0.0.1:8090 --skill summarize=svc://summarizer:run
```
