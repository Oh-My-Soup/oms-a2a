//! Fail-closed External-Network <-> OMS Mesh gateway bridge implementing [`A2aExecutor`].
//!
//! # Security Boundaries
//!
//! - **Explicit allowlist only (fail closed)**: Only skills explicitly registered in
//!   [`BridgePolicy`] are advertised in the public [`AgentCard`] and dispatchable from external
//!   A2A clients.
//! - **Hard internal-target blocklist**: Targets referencing mesh administration, policy,
//!   tokens, credentials, control-plane, relays, or wildcards are unconditionally rejected at
//!   both policy registration and dispatch time.
//! - **Isolated guest sessions**: Every incoming A2A task is mapped into an isolated guest session
//!   keyed by `(tenant, caller_principal, task_id)` with bounded payload sizes, cancellation
//!   propagation, and `oms-security-runtime` secret redaction on all outbound status/artifact text.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;

use crate::{
    error::A2aError,
    model::{
        AgentCapabilities, AgentCard, AgentInterface, AgentSkill, Artifact, ArtifactId, Message,
        MetadataMap, Part, PartContent, SecretString, TaskId, TaskState, TenantId,
        redact_secrets_in_text,
    },
    runtime::{
        A2aExecutor, CallerIdentity, CancellationHandle, ExecutionContext, ExecutionOutcome,
        TaskEventSink,
    },
};

/// Default maximum total inbound payload bytes translated into a single mesh skill dispatch
/// (256 KiB).
pub const DEFAULT_BRIDGE_MAX_PAYLOAD_BYTES: usize = 256 * 1024;

/// Maximum active guest session cancellation records tracked in memory.
pub const MAX_TRACKED_GUEST_SESSIONS: usize = 4_096;

/// Substrings forbidden inside published internal mesh target identifiers (fail-closed guard).
const FORBIDDEN_INTERNAL_TARGET_TOKENS: &[&str] = &[
    "mesh://",
    "admin",
    "policy",
    "token",
    "control_plane",
    "control-plane",
    "revocation",
    "credential",
    "secret",
    "relay",
    "bootstrap",
    "invite",
    "*",
];

/// Allowlist entry mapping one external A2A skill to one internal OMS mesh service/agent target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedSkillRule {
    /// External A2A skill ID advertised in `AgentCard.skills`.
    pub skill_id: String,
    /// Human-readable skill display name.
    pub name: String,
    /// Human-readable skill description.
    pub description: String,
    /// Discovery tags for the advertised skill.
    pub tags: Vec<String>,
    /// Internal mesh service target (e.g. `"svc://summarize"`). Never exposed externally.
    pub target_service: String,
    /// Operation name dispatched on `target_service` (e.g. `"execute"`).
    pub operation: String,
    /// Caller scopes required to invoke this skill.
    pub required_scopes: Vec<String>,
    /// Optional explicit tenant allowlist (`None` allows any authenticated caller tenant).
    pub allowed_tenants: Option<BTreeSet<TenantId>>,
    /// Maximum inbound payload bytes permitted for this skill.
    pub max_payload_bytes: usize,
}

impl PublishedSkillRule {
    /// Construct a validated allowlist entry for an external skill targeting `target_service`.
    pub fn new(
        skill_id: impl Into<String>,
        name: impl Into<String>,
        description: impl Into<String>,
        target_service: impl Into<String>,
        operation: impl Into<String>,
    ) -> Result<Self, A2aError> {
        let skill_id_str = skill_id.into();
        let target_str = target_service.into();
        let op_str = operation.into();
        validate_safe_skill_id(&skill_id_str)?;
        validate_published_target(&target_str)?;
        validate_safe_operation(&op_str)?;

        Ok(Self {
            skill_id: skill_id_str,
            name: name.into(),
            description: description.into(),
            tags: Vec::new(),
            target_service: target_str,
            operation: op_str,
            required_scopes: Vec::new(),
            allowed_tenants: None,
            max_payload_bytes: DEFAULT_BRIDGE_MAX_PAYLOAD_BYTES,
        })
    }

    /// Attach discovery tags for the public `AgentCard`.
    pub fn with_tags(mut self, tags: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.tags = tags.into_iter().map(Into::into).collect();
        self
    }

    /// Require all listed OAuth/API scopes on the authenticated caller.
    pub fn with_required_scopes(
        mut self,
        scopes: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.required_scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// Restrict invocation to the specified tenant identifiers.
    pub fn with_allowed_tenants(mut self, tenants: impl IntoIterator<Item = TenantId>) -> Self {
        self.allowed_tenants = Some(tenants.into_iter().collect());
        self
    }

    /// Override the per-invocation inbound payload byte bound.
    pub fn with_max_payload_bytes(mut self, max_bytes: usize) -> Self {
        self.max_payload_bytes = max_bytes.max(1_024);
        self
    }
}

/// Fail-closed policy governing what an [`A2aMeshBridge`] exposes to external A2A networks.
#[derive(Clone, Default)]
pub struct BridgePolicy {
    skills: BTreeMap<String, PublishedSkillRule>,
    redacted_secrets: Vec<SecretString>,
    allow_anonymous_callers: bool,
}

impl fmt::Debug for BridgePolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BridgePolicy")
            .field("published_skill_count", &self.skills.len())
            .field("redacted_secret_count", &self.redacted_secrets.len())
            .field("allow_anonymous_callers", &self.allow_anonymous_callers)
            .finish()
    }
}

impl BridgePolicy {
    /// Start an empty fail-closed policy (denies all skills until explicitly allowlisted).
    pub fn new() -> Self {
        Self::default()
    }

    /// Explicitly allowlist one published skill rule (re-validating the internal target).
    pub fn allow_skill(mut self, rule: PublishedSkillRule) -> Result<Self, A2aError> {
        validate_safe_skill_id(&rule.skill_id)?;
        validate_published_target(&rule.target_service)?;
        validate_safe_operation(&rule.operation)?;
        self.skills.insert(rule.skill_id.clone(), rule);
        Ok(self)
    }

    /// Register sensitive secret values that must always be redacted before leaving the mesh
    /// bridge toward external A2A callers.
    pub fn with_redacted_secret(mut self, secret: SecretString) -> Self {
        self.redacted_secrets.push(secret);
        self
    }

    /// Explicitly allow anonymous callers (default `false` — fail closed!).
    pub const fn with_allow_anonymous_callers(mut self, allowed: bool) -> Self {
        self.allow_anonymous_callers = allowed;
        self
    }

    /// Borrow all explicitly published skills.
    pub const fn skills(&self) -> &BTreeMap<String, PublishedSkillRule> {
        &self.skills
    }
}

/// Binary or URL attachment translated from an inbound A2A [`Part`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeAttachment {
    /// Optional filename supplied by the caller.
    pub filename: Option<String>,
    /// Optional MIME media type.
    pub media_type: Option<String>,
    /// Either inline raw bytes or an external URL reference.
    pub content: BridgeAttachmentContent,
}

/// Content variant of [`BridgeAttachment`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeAttachmentContent {
    /// Bounded raw file bytes.
    Raw(Vec<u8>),
    /// External URL reference (never fetched automatically by the bridge).
    Url(String),
}

/// Isolated guest-session dispatch submitted to [`MeshBridgeBackend`].
#[derive(Debug)]
pub struct MeshSkillDispatch {
    /// Isolated guest session key scoped to `(tenant, caller_principal, task_id)`.
    pub guest_session_id: String,
    /// Optional authenticated caller tenant.
    pub tenant: Option<TenantId>,
    /// Authenticated caller principal.
    pub caller_principal: String,
    /// External skill ID matched against [`BridgePolicy`].
    pub skill_id: String,
    /// Internal allowlisted mesh service target.
    pub target_service: String,
    /// Internal mesh operation name.
    pub operation: String,
    /// Concatenated text prompt extracted from inbound A2A text parts.
    pub prompt_text: String,
    /// Structured JSON inputs extracted from inbound A2A data parts.
    pub structured_inputs: Vec<serde_json::Value>,
    /// Bounded attachments extracted from inbound A2A raw/url parts.
    pub attachments: Vec<BridgeAttachment>,
    /// Cooperative cancellation handle triggered on A2A `CancelTask`.
    pub cancellation: CancellationHandle,
}

/// Artifact emitted back from a mesh skill execution.
#[derive(Debug, Clone, PartialEq)]
pub struct BridgeArtifact {
    /// Optional human-readable artifact name.
    pub name: Option<String>,
    /// Optional human-readable description.
    pub description: Option<String>,
    /// Text, data, or binary output parts (redacted by [`A2aMeshBridge`] before emission).
    pub parts: Vec<Part>,
}

/// Outcome returned by [`MeshBridgeBackend::invoke_skill`].
#[derive(Debug, Clone, PartialEq)]
pub struct MeshSkillOutput {
    /// Final A2A task state (typically `TaskState::Completed` or `TaskState::InputRequired`).
    pub final_state: TaskState,
    /// Optional intermediate progress status messages emitted prior to final state.
    pub status_updates: Vec<String>,
    /// Optional final agent reply text.
    pub reply_text: Option<String>,
    /// Output artifacts to emit for the task.
    pub artifacts: Vec<BridgeArtifact>,
}

impl MeshSkillOutput {
    /// Convenience constructor for a completed text reply with one text artifact.
    pub fn completed_text(reply: impl Into<String>) -> Self {
        let text = reply.into();
        Self {
            final_state: TaskState::Completed,
            status_updates: Vec::new(),
            reply_text: Some(text.clone()),
            artifacts: vec![BridgeArtifact {
                name: Some("result".to_owned()),
                description: None,
                parts: vec![Part::text(text).with_media_type("text/plain")],
            }],
        }
    }
}

/// Transport-agnostic backend trait executed by [`A2aMeshBridge`] for allowlisted guest skills.
#[async_trait]
pub trait MeshBridgeBackend: Send + Sync + 'static {
    /// Invoke an allowlisted internal mesh skill inside an isolated guest context.
    async fn invoke_skill(&self, dispatch: MeshSkillDispatch) -> Result<MeshSkillOutput, A2aError>;

    /// Optional cooperative cancellation hook for an active guest session.
    async fn cancel_guest_session(&self, _guest_session_id: &str) -> Result<(), A2aError> {
        Ok(())
    }
}

/// External-Network <-> OMS Mesh gateway bridge implementing [`A2aExecutor`].
pub struct A2aMeshBridge {
    policy: BridgePolicy,
    backend: Arc<dyn MeshBridgeBackend>,
    active_sessions: Mutex<BTreeMap<TaskId, String>>,
}

impl fmt::Debug for A2aMeshBridge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("A2aMeshBridge")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl A2aMeshBridge {
    /// Construct a fail-closed [`A2aMeshBridge`] backed by `backend` and governed by `policy`.
    pub fn new(policy: BridgePolicy, backend: Arc<dyn MeshBridgeBackend>) -> Self {
        Self {
            policy,
            backend,
            active_sessions: Mutex::new(BTreeMap::new()),
        }
    }

    /// Borrow the active [`BridgePolicy`].
    pub const fn policy(&self) -> &BridgePolicy {
        &self.policy
    }

    /// Build a least-privilege public [`AgentCard`] advertising ONLY allowlisted skills and
    /// exposing ZERO internal mesh topology, node keys, or unlisted agents.
    pub fn build_public_agent_card(
        &self,
        name: impl Into<String>,
        description: impl Into<String>,
        version: impl Into<String>,
        supported_interfaces: Vec<AgentInterface>,
        capabilities: AgentCapabilities,
    ) -> AgentCard {
        let skills = self
            .policy
            .skills
            .values()
            .map(|rule| AgentSkill {
                id: rule.skill_id.clone(),
                name: rule.name.clone(),
                description: rule.description.clone(),
                tags: rule.tags.clone(),
                examples: Vec::new(),
                input_modes: vec!["text/plain".to_owned(), "application/json".to_owned()],
                output_modes: vec!["text/plain".to_owned(), "application/json".to_owned()],
                security_requirements: Vec::new(),
            })
            .collect();

        AgentCard {
            name: name.into(),
            description: description.into(),
            supported_interfaces,
            provider: None,
            version: version.into(),
            documentation_url: None,
            capabilities,
            security_schemes: BTreeMap::new(),
            security_requirements: Vec::new(),
            default_input_modes: vec!["text/plain".to_owned(), "application/json".to_owned()],
            default_output_modes: vec!["text/plain".to_owned(), "application/json".to_owned()],
            skills,
            signatures: Vec::new(),
            icon_url: None,
        }
    }

    fn resolve_skill_rule(
        &self,
        caller: &CallerIdentity,
        msg_meta: Option<&MetadataMap>,
        req_meta: Option<&MetadataMap>,
    ) -> Result<&PublishedSkillRule, A2aError> {
        if !self.policy.allow_anonymous_callers
            && caller.auth_scheme().eq_ignore_ascii_case("anonymous")
        {
            return Err(A2aError::Unauthenticated {
                message: "mesh bridge requires an authenticated caller identity".to_owned(),
                challenge: None,
            });
        }
        if self.policy.skills.is_empty() {
            return Err(A2aError::PermissionDenied {
                message: "no mesh skills are published on this bridge".to_owned(),
                required_scope: None,
            });
        }

        let requested_skill = extract_skill_id(msg_meta).or_else(|| extract_skill_id(req_meta));
        let rule = match requested_skill {
            Some(skill_id) => {
                self.policy
                    .skills
                    .get(skill_id)
                    .ok_or_else(|| A2aError::PermissionDenied {
                        message: format!("skill `{skill_id}` is not published on this mesh bridge"),
                        required_scope: None,
                    })?
            }
            None if self.policy.skills.len() == 1 => self
                .policy
                .skills
                .values()
                .next()
                .ok_or_else(|| A2aError::PermissionDenied {
                    message: "no mesh skills are published on this bridge".to_owned(),
                    required_scope: None,
                })?,
            None => {
                return Err(A2aError::invalid_field(
                    "metadata.skillId",
                    "multiple skills are published; caller must specify `metadata.skillId`",
                ));
            }
        };

        // Defense-in-depth re-check against internal admin targets at dispatch time.
        validate_published_target(&rule.target_service)?;

        if let Some(allowed_tenants) = &rule.allowed_tenants {
            let permitted = caller
                .tenant()
                .is_some_and(|tid| allowed_tenants.contains(tid));
            if !permitted {
                return Err(A2aError::PermissionDenied {
                    message: "caller tenant is not authorized to invoke this published skill"
                        .to_owned(),
                    required_scope: None,
                });
            }
        }

        for req_scope in &rule.required_scopes {
            if !caller.has_scope(req_scope) {
                return Err(A2aError::PermissionDenied {
                    message: format!(
                        "caller missing required scope `{req_scope}` for skill `{}`",
                        rule.skill_id
                    ),
                    required_scope: Some(req_scope.clone()),
                });
            }
        }

        Ok(rule)
    }

    fn redact_text(&self, text: &str) -> String {
        let refs: Vec<&SecretString> = self.policy.redacted_secrets.iter().collect();
        redact_secrets_in_text(text, &refs)
    }

    fn redact_part(&self, part: Part) -> Part {
        let content = match part.content {
            PartContent::Text(txt) => PartContent::Text(self.redact_text(&txt)),
            PartContent::Data(val) => PartContent::Data(self.redact_json_value(val)),
            PartContent::Url(url) => {
                PartContent::Url(crate::model::ids::redact_url_for_debug(&url))
            }
            PartContent::Raw(bytes) => PartContent::Raw(bytes),
        };
        Part {
            content,
            metadata: part.metadata,
            filename: part.filename,
            media_type: part.media_type,
        }
    }

    fn redact_json_value(&self, value: serde_json::Value) -> serde_json::Value {
        match value {
            serde_json::Value::String(text) => serde_json::Value::String(self.redact_text(&text)),
            serde_json::Value::Array(items) => serde_json::Value::Array(
                items
                    .into_iter()
                    .map(|item| self.redact_json_value(item))
                    .collect(),
            ),
            serde_json::Value::Object(map) => serde_json::Value::Object(
                map.into_iter()
                    .map(|(key, val)| (key, self.redact_json_value(val)))
                    .collect(),
            ),
            other => other,
        }
    }
}

#[async_trait]
impl A2aExecutor for A2aMeshBridge {
    async fn execute(
        &self,
        ctx: ExecutionContext,
        sink: TaskEventSink,
    ) -> Result<ExecutionOutcome, A2aError> {
        let rule = self
            .resolve_skill_rule(
                &ctx.caller,
                ctx.message.metadata.as_ref(),
                ctx.metadata.as_ref(),
            )?
            .clone();

        let (prompt_text, structured_inputs, attachments) =
            translate_inbound_parts(&ctx.message.parts, rule.max_payload_bytes)?;

        let tenant_label = ctx.caller.tenant().map_or("default", TenantId::as_str);
        let guest_session_id = format!(
            "guest:{tenant_label}:{}:{}",
            ctx.caller.principal(),
            ctx.task_id.as_str()
        );

        if let Ok(mut guard) = self.active_sessions.lock() {
            if guard.len() < MAX_TRACKED_GUEST_SESSIONS {
                guard.insert(ctx.task_id.clone(), guest_session_id.clone());
            }
        }

        sink.update_status(TaskState::Working, None, None)?;

        let mut cancel_watch = ctx.cancellation.clone();
        let dispatch = MeshSkillDispatch {
            guest_session_id: guest_session_id.clone(),
            tenant: ctx.caller.tenant().cloned(),
            caller_principal: ctx.caller.principal().to_owned(),
            skill_id: rule.skill_id.clone(),
            target_service: rule.target_service.clone(),
            operation: rule.operation.clone(),
            prompt_text,
            structured_inputs,
            attachments,
            cancellation: ctx.cancellation,
        };

        let result = tokio::select! {
            biased;
            () = cancel_watch.cancelled() => {
                drop(self.backend.cancel_guest_session(&guest_session_id).await);
                remove_active_session(&self.active_sessions, &ctx.task_id);
                return Ok(ExecutionOutcome::TaskUpdated);
            }
            res = self.backend.invoke_skill(dispatch) => res,
        };

        remove_active_session(&self.active_sessions, &ctx.task_id);

        match result {
            Ok(output) => {
                for update in output.status_updates {
                    let safe_update = self.redact_text(&update);
                    sink.update_status(
                        TaskState::Working,
                        Some(Message::agent_text(safe_update)),
                        None,
                    )?;
                }
                for bridge_art in output.artifacts {
                    let parts: Vec<Part> = bridge_art
                        .parts
                        .into_iter()
                        .map(|part| self.redact_part(part))
                        .collect();
                    if !parts.is_empty() {
                        sink.emit_artifact(
                            Artifact {
                                artifact_id: ArtifactId::generate(),
                                name: bridge_art.name,
                                description: bridge_art.description,
                                parts,
                                metadata: None,
                                extensions: Vec::new(),
                            },
                            false,
                            true,
                            None,
                        )?;
                    }
                }
                let final_msg = output
                    .reply_text
                    .map(|text| Message::agent_text(self.redact_text(&text)));
                let target_state = if output.final_state == TaskState::Unspecified {
                    TaskState::Completed
                } else {
                    output.final_state
                };
                sink.update_status(target_state, final_msg, None)?;
                Ok(ExecutionOutcome::TaskUpdated)
            }
            Err(err) => {
                let safe_msg = self.redact_text(&err.public_message());
                drop(sink.update_status(
                    TaskState::Failed,
                    Some(Message::agent_text(safe_msg)),
                    None,
                ));
                Ok(ExecutionOutcome::TaskUpdated)
            }
        }
    }

    async fn on_cancel(&self, task_id: &TaskId, _caller: &CallerIdentity) -> Result<(), A2aError> {
        let session_id = self
            .active_sessions
            .lock()
            .ok()
            .and_then(|mut guard| guard.remove(task_id));
        if let Some(guest_session) = session_id {
            self.backend.cancel_guest_session(&guest_session).await?;
        }
        Ok(())
    }
}

fn remove_active_session(map: &Mutex<BTreeMap<TaskId, String>>, task_id: &TaskId) {
    if let Ok(mut guard) = map.lock() {
        guard.remove(task_id);
    }
}

fn extract_skill_id(meta: Option<&MetadataMap>) -> Option<&str> {
    meta?
        .get("skillId")?
        .as_str()
        .map(str::trim)
        .filter(|val| !val.is_empty())
}

fn translate_inbound_parts(
    parts: &[Part],
    max_bytes: usize,
) -> Result<(String, Vec<serde_json::Value>, Vec<BridgeAttachment>), A2aError> {
    let mut text_chunks = Vec::new();
    let mut data_values = Vec::new();
    let mut attachments = Vec::new();
    let mut total_bytes: usize = 0;

    for part in parts {
        match &part.content {
            PartContent::Text(text) => {
                total_bytes = add_checked_payload(total_bytes, text.len(), max_bytes)?;
                text_chunks.push(text.as_str());
            }
            PartContent::Data(val) => {
                let encoded_len = serde_json::to_vec(val).map_or(0, |vec| vec.len());
                total_bytes = add_checked_payload(total_bytes, encoded_len, max_bytes)?;
                data_values.push(val.clone());
            }
            PartContent::Raw(raw) => {
                total_bytes = add_checked_payload(total_bytes, raw.len(), max_bytes)?;
                attachments.push(BridgeAttachment {
                    filename: part.filename.clone(),
                    media_type: part.media_type.clone(),
                    content: BridgeAttachmentContent::Raw(raw.clone()),
                });
            }
            PartContent::Url(url) => {
                total_bytes = add_checked_payload(total_bytes, url.len(), max_bytes)?;
                attachments.push(BridgeAttachment {
                    filename: part.filename.clone(),
                    media_type: part.media_type.clone(),
                    content: BridgeAttachmentContent::Url(url.clone()),
                });
            }
        }
    }

    Ok((text_chunks.join("\n"), data_values, attachments))
}

fn add_checked_payload(acc: usize, add: usize, max_bytes: usize) -> Result<usize, A2aError> {
    let next = acc.checked_add(add).ok_or_else(|| {
        A2aError::payload_too_large("mesh bridge inbound payload overflow", max_bytes)
    })?;
    if next > max_bytes {
        return Err(A2aError::payload_too_large(
            "inbound A2A message exceeds published mesh skill payload limit",
            max_bytes,
        ));
    }
    Ok(next)
}

fn validate_safe_skill_id(skill_id: &str) -> Result<(), A2aError> {
    let trimmed = skill_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
    {
        return Err(A2aError::invalid_field(
            "skillId",
            "published skillId must be non-empty, <= 128 bytes, and contain no whitespace, control chars, or path separators",
        ));
    }
    Ok(())
}

fn validate_safe_operation(op: &str) -> Result<(), A2aError> {
    let trimmed = op.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
        return Err(A2aError::invalid_field(
            "operation",
            "published skill operation must be non-empty and <= 128 bytes",
        ));
    }
    Ok(())
}

/// Fail-closed validation ensuring internal mesh admin, policy, token, credential, or wildcard
/// targets can NEVER be published to external A2A callers.
pub fn validate_published_target(target: &str) -> Result<(), A2aError> {
    let trimmed = target.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
        return Err(A2aError::invalid_field(
            "targetService",
            "published target service must be non-empty and <= 256 bytes",
        ));
    }
    if trimmed.contains("..") {
        return Err(A2aError::PermissionDenied {
            message: "published target service contains forbidden traversal sequence".to_owned(),
            required_scope: None,
        });
    }
    let lower = trimmed.to_ascii_lowercase();
    for forbidden in FORBIDDEN_INTERNAL_TARGET_TOKENS {
        if lower.contains(forbidden) {
            return Err(A2aError::PermissionDenied {
                message: format!(
                    "target `{trimmed}` is blocked from external A2A exposure (matches forbidden internal boundary `{forbidden}`)"
                ),
                required_scope: None,
            });
        }
    }
    Ok(())
}
