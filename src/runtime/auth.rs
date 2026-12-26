//! Multi-tenant caller identity and fail-closed authorization scoping (A2A Section 13.1 & 13.3).

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use crate::{
    error::A2aError,
    model::{SecurityRequirement, SecurityScheme, TaskId, TenantId, ValidationError},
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

    /// Canonical lowercase authentication scheme used for cross-scheme isolation keying.
    pub fn normalized_auth_scheme(&self) -> String {
        self.auth_scheme.trim().to_ascii_lowercase()
    }

    /// Returns `true` if this caller authenticated via a real scheme (not `"anonymous"`).
    pub fn is_authenticated(&self) -> bool {
        !self.auth_scheme.trim().eq_ignore_ascii_case("anonymous")
    }

    /// Enforce that this caller owns `(owner_tenant, owner_auth_scheme, owner_principal)`.
    ///
    /// - Anonymous callers never share ownership across requests (always rejected fail-closed).
    /// - Cross-scheme callers with identical principal strings (e.g. `Bearer` `"alice"` vs
    ///   `ApiKey` `"alice"`) are strictly isolated.
    /// - Per A2A Section 13.1, any mismatch returns [`A2aError::TaskNotFound`] without revealing
    ///   whether the task exists.
    pub fn authorize_task_owner(
        &self,
        task_id: &TaskId,
        owner_tenant: Option<&TenantId>,
        owner_auth_scheme: &str,
        owner_principal: &str,
    ) -> Result<(), A2aError> {
        if !self.is_authenticated() || owner_auth_scheme.eq_ignore_ascii_case("anonymous") {
            return Err(A2aError::task_not_found(task_id.as_str()));
        }
        if self.tenant.as_ref() == owner_tenant
            && self.normalized_auth_scheme() == owner_auth_scheme.trim().to_ascii_lowercase()
            && self.principal == owner_principal
        {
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

    /// Verify that this caller satisfies at least one [`SecurityRequirement`] alternative
    /// (OR-of-ANDs semantics per `OpenAPI` / A2A Section 4.5 & 13.3).
    ///
    /// Returns `Ok(())` immediately if `requirements` is empty.
    pub fn check_security_requirements(
        &self,
        security_schemes: &BTreeMap<String, SecurityScheme>,
        requirements: &[SecurityRequirement],
    ) -> Result<(), A2aError> {
        if requirements.is_empty() {
            return Ok(());
        }
        let mut first_missing_scope: Option<String> = None;
        for req in requirements {
            if req.schemes.is_empty() {
                return Ok(());
            }
            let mut all_satisfied = true;
            for (scheme_name, required_scopes) in &req.schemes {
                if let Some(declared_scheme) = security_schemes.get(scheme_name) {
                    if !self.matches_declared_scheme(declared_scheme) {
                        all_satisfied = false;
                        break;
                    }
                }
                for scope in &required_scopes.list {
                    if !self.has_scope(scope) && !self.has_scope("*") && !self.has_scope("a2a:*") {
                        if first_missing_scope.is_none() {
                            first_missing_scope = Some(scope.clone());
                        }
                        all_satisfied = false;
                        break;
                    }
                }
                if !all_satisfied {
                    break;
                }
            }
            if all_satisfied {
                return Ok(());
            }
        }
        Err(A2aError::PermissionDenied {
            message: "caller does not satisfy agent security requirements or required scopes"
                .to_owned(),
            required_scope: first_missing_scope,
        })
    }

    fn matches_declared_scheme(&self, declared: &SecurityScheme) -> bool {
        let actual = self.normalized_auth_scheme();
        match declared {
            SecurityScheme::ApiKey(_) => actual == "apikey" || actual == "api_key",
            SecurityScheme::HttpAuth(http_auth) => {
                actual == http_auth.scheme.trim().to_ascii_lowercase()
            }
            SecurityScheme::OAuth2(_) | SecurityScheme::OpenIdConnect(_) => {
                actual == "bearer" || actual == "oauth2" || actual == "oidc"
            }
            SecurityScheme::MutualTls(_) => actual == "mtls" || actual == "mutualtls",
        }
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
