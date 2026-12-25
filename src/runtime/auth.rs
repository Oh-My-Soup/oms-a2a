//! Multi-tenant caller identity and fail-closed authorization scoping (A2A Section 13.1).

use std::{collections::BTreeSet, fmt};

use crate::{
    error::A2aError,
    model::{TaskId, TenantId, ValidationError},
};

/// Maximum UTF-8 byte length for a principal identifier.
pub const MAX_PRINCIPAL_BYTES: usize = 256;

/// Maximum UTF-8 byte length for an authentication scheme name.
pub const MAX_AUTH_SCHEME_BYTES: usize = 64;

/// Maximum number of scopes attached to a single [`CallerIdentity`].
pub const MAX_CALLER_SCOPES: usize = 128;

/// Authenticated caller identity enforced before every A2A runtime operation (Section 13.1).
///
/// Never stores raw secrets or bearer tokens; `Debug` outputs only safe authorization metadata.
#[derive(Clone, PartialEq, Eq)]
pub struct CallerIdentity {
    principal: String,
    tenant: Option<TenantId>,
    scopes: BTreeSet<String>,
    auth_scheme: String,
}

impl fmt::Debug for CallerIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CallerIdentity")
            .field("principal", &self.principal)
            .field("tenant", &self.tenant)
            .field("auth_scheme", &self.auth_scheme)
            .field("scope_count", &self.scopes.len())
            .finish()
    }
}

impl CallerIdentity {
    /// Construct a validated caller identity.
    pub fn new(
        principal: impl Into<String>,
        tenant: Option<TenantId>,
        scopes: impl IntoIterator<Item = impl Into<String>>,
        auth_scheme: impl Into<String>,
    ) -> Result<Self, A2aError> {
        let principal_str = principal.into();
        validate_safe_label("principal", &principal_str, MAX_PRINCIPAL_BYTES)?;

        let scheme_str = auth_scheme.into();
        validate_safe_label("auth_scheme", &scheme_str, MAX_AUTH_SCHEME_BYTES)?;

        let mut scope_set = BTreeSet::new();
        for raw_scope in scopes {
            let scope = raw_scope.into();
            validate_safe_label("scope", &scope, MAX_PRINCIPAL_BYTES)?;
            if scope_set.len() >= MAX_CALLER_SCOPES && !scope_set.contains(&scope) {
                return Err(A2aError::invalid_field(
                    "scopes",
                    format!("caller exceeds maximum of {MAX_CALLER_SCOPES} scopes"),
                ));
            }
            scope_set.insert(scope);
        }

        Ok(Self {
            principal: principal_str,
            tenant,
            scopes: scope_set,
            auth_scheme: scheme_str,
        })
    }

    /// Authenticated principal identifier (e.g. subject, user ID, service account, or mesh node).
    pub fn principal(&self) -> &str {
        &self.principal
    }

    /// Optional multi-tenant isolation boundary bound to this caller.
    pub fn tenant(&self) -> Option<&TenantId> {
        self.tenant.as_ref()
    }

    /// Authorized scopes granted to this caller.
    pub fn scopes(&self) -> &BTreeSet<String> {
        &self.scopes
    }

    /// Returns `true` if this caller possesses `scope`.
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.contains(scope)
    }

    /// Authentication scheme used to establish this identity (e.g. `"Bearer"`, `"mTLS"`,
    /// `"ApiKey"`).
    pub fn auth_scheme(&self) -> &str {
        &self.auth_scheme
    }

    /// Enforce that this caller owns `(owner_tenant, owner_principal)`.
    ///
    /// Per A2A Section 13.1, cross-tenant or cross-caller access always returns
    /// [`A2aError::TaskNotFound`] without revealing whether the task exists.
    pub fn authorize_task_owner(
        &self,
        task_id: &TaskId,
        owner_tenant: Option<&TenantId>,
        owner_principal: &str,
    ) -> Result<(), A2aError> {
        if self.tenant.as_ref() == owner_tenant && self.principal == owner_principal {
            Ok(())
        } else {
            Err(A2aError::task_not_found(task_id.as_str()))
        }
    }

    /// Enforce that a request's explicit `tenant` field matches this caller's bound tenant.
    ///
    /// For task-scoped operations, pass `Some(task_id)` so mismatches fail closed with
    /// [`A2aError::TaskNotFound`] without leaking existence; for non-task operations, pass `None`
    /// to return [`A2aError::PermissionDenied`].
    pub fn check_request_tenant(
        &self,
        request_tenant: Option<&TenantId>,
        task_id: Option<&TaskId>,
    ) -> Result<(), A2aError> {
        if let Some(req_tenant) = request_tenant {
            if self.tenant.as_ref() != Some(req_tenant) {
                return match task_id {
                    Some(tid) => Err(A2aError::task_not_found(tid.as_str())),
                    None => Err(A2aError::PermissionDenied {
                        message: "request tenant does not match authenticated caller tenant"
                            .to_owned(),
                        required_scope: None,
                    }),
                };
            }
        }
        Ok(())
    }
}

fn validate_safe_label(kind: &'static str, raw: &str, max_bytes: usize) -> Result<(), A2aError> {
    if raw.trim().is_empty() {
        return Err(A2aError::from(ValidationError::Empty { kind }));
    }
    if raw.len() > max_bytes {
        return Err(A2aError::from(ValidationError::TooLong {
            kind,
            max_bytes,
            actual_bytes: raw.len(),
        }));
    }
    if raw.bytes().any(|byte| byte == 0) || raw.chars().any(char::is_control) {
        return Err(A2aError::from(ValidationError::InvalidCharacters {
            kind,
            reason: "control characters and null bytes are forbidden",
        }));
    }
    Ok(())
}
