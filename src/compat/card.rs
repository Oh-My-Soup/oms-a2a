//! A2A v0.3.0 <-> v1.0.1 `AgentCard` normalization and backwards-compatible emission.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::{
    error::A2aError,
    model::{
        AgentCapabilities, AgentCard, AgentCardSignature, AgentExtension, AgentInterface,
        AgentProvider, AgentSkill, ApiKeySecurityScheme, AuthorizationCodeOAuthFlow,
        ClientCredentialsOAuthFlow, HttpAuthSecurityScheme, ImplicitOAuthFlow,
        MutualTlsSecurityScheme, OAuth2SecurityScheme, OAuthFlows, OpenIdConnectSecurityScheme,
        PROTOCOL_BINDING_JSONRPC, PasswordOAuthFlow, SecurityRequirement, SecurityScheme,
        StringList,
    },
};

/// A2A v0.3.0 `AgentInterface` (`{ url, transport }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V03AgentInterface {
    /// Target URL where this transport is exposed.
    pub url: String,
    /// Transport protocol name (`JSONRPC`, `GRPC`, `HTTP+JSON`, or custom URI).
    pub transport: String,
}

/// A2A v0.3.0 `AgentCapabilities`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V03AgentCapabilities {
    /// Whether streaming SSE is supported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub streaming: Option<bool>,
    /// Whether push notifications are supported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_notifications: Option<bool>,
    /// Legacy v0.3.0 flag indicating state transition history support.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_transition_history: Option<bool>,
    /// Protocol extensions declared by the agent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<AgentExtension>,
}

/// A2A v0.3.0 `AgentSkill` using `OpenAPI` 3.0 `security` arrays.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V03AgentSkill {
    /// Unique skill identifier.
    pub id: String,
    /// Human-readable skill name.
    pub name: String,
    /// Detailed skill description.
    pub description: String,
    /// Keyword tags.
    pub tags: Vec<String>,
    /// Optional example prompts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub examples: Vec<String>,
    /// Optional skill-specific input MIME types.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input_modes: Vec<String>,
    /// Optional skill-specific output MIME types.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub output_modes: Vec<String>,
    /// `OpenAPI` 3.0 security requirement list (`[{ scheme: [scopes] }]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub security: Vec<BTreeMap<String, Vec<String>>>,
}

/// A2A v0.3.0 `AuthorizationCodeOAuthFlow` (strictly omits v1.0-only `pkceRequired`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V03AuthorizationCodeOAuthFlow {
    /// Authorization endpoint URL.
    pub authorization_url: String,
    /// Token endpoint URL.
    pub token_url: String,
    /// Optional refresh token endpoint URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_url: Option<String>,
    /// Map of available OAuth scopes to human-readable descriptions.
    #[serde(default)]
    pub scopes: BTreeMap<String, String>,
}

impl From<V03AuthorizationCodeOAuthFlow> for AuthorizationCodeOAuthFlow {
    fn from(flow: V03AuthorizationCodeOAuthFlow) -> Self {
        Self {
            authorization_url: flow.authorization_url,
            token_url: flow.token_url,
            refresh_url: flow.refresh_url,
            scopes: flow.scopes,
            pkce_required: false,
        }
    }
}

impl From<&AuthorizationCodeOAuthFlow> for V03AuthorizationCodeOAuthFlow {
    fn from(flow: &AuthorizationCodeOAuthFlow) -> Self {
        Self {
            authorization_url: flow.authorization_url.clone(),
            token_url: flow.token_url.clone(),
            refresh_url: flow.refresh_url.clone(),
            scopes: flow.scopes.clone(),
        }
    }
}

/// A2A v0.3.0 `OAuthFlows` object (`OpenAPI` 3.0 shape with optional named flow properties;
/// strictly excludes v1.0-only `deviceCode` and `pkceRequired`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V03OAuthFlows {
    /// Authorization Code flow configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_code: Option<V03AuthorizationCodeOAuthFlow>,
    /// Client Credentials flow configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_credentials: Option<ClientCredentialsOAuthFlow>,
    /// Implicit flow configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub implicit: Option<ImplicitOAuthFlow>,
    /// Resource Owner Password flow configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<PasswordOAuthFlow>,
}

impl V03OAuthFlows {
    /// Expand every populated v0.3.0 flow into `(flow_suffix, OAuthFlows)` pairs so multi-flow
    /// v0.3.0 OAuth objects are preserved without silent loss.
    fn into_v1_flows(self) -> Vec<(&'static str, OAuthFlows)> {
        let mut out = Vec::new();
        if let Some(cfg) = self.authorization_code {
            out.push((
                "authorizationCode",
                OAuthFlows::AuthorizationCode(cfg.into()),
            ));
        }
        if let Some(cfg) = self.client_credentials {
            out.push(("clientCredentials", OAuthFlows::ClientCredentials(cfg)));
        }
        if let Some(cfg) = self.implicit {
            out.push(("implicit", OAuthFlows::Implicit(cfg)));
        }
        if let Some(cfg) = self.password {
            out.push(("password", OAuthFlows::Password(cfg)));
        }
        out
    }
}

/// A2A v0.3.0 `OpenAPI` 3.0 tagged `SecurityScheme`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum V03SecurityScheme {
    /// API key scheme (`type: "apiKey"`).
    #[serde(rename = "apiKey")]
    ApiKey {
        /// Optional description.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        /// Key location (`"header"`, `"query"`, `"cookie"`).
        #[serde(rename = "in")]
        location: String,
        /// Parameter or header name.
        name: String,
    },
    /// HTTP authentication scheme (`type: "http"`).
    #[serde(rename = "http")]
    Http {
        /// Optional description.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        /// HTTP authentication scheme name (e.g. `"Bearer"`).
        scheme: String,
        /// Optional bearer format hint.
        #[serde(
            default,
            rename = "bearerFormat",
            skip_serializing_if = "Option::is_none"
        )]
        bearer_format: Option<String>,
    },
    /// OAuth 2.0 scheme (`type: "oauth2"`).
    #[serde(rename = "oauth2")]
    OAuth2 {
        /// Optional description.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        /// OAuth flows object.
        flows: Box<V03OAuthFlows>,
        /// Optional RFC 8414 metadata URL.
        #[serde(
            default,
            rename = "oauth2MetadataUrl",
            skip_serializing_if = "Option::is_none"
        )]
        oauth2_metadata_url: Option<String>,
    },
    /// `OpenID` Connect scheme (`type: "openIdConnect"`).
    #[serde(rename = "openIdConnect")]
    OpenIdConnect {
        /// Optional description.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        /// Discovery URL.
        #[serde(rename = "openIdConnectUrl")]
        open_id_connect_url: String,
    },
    /// Mutual TLS scheme (`type: "mutualTLS"`).
    #[serde(rename = "mutualTLS")]
    MutualTls {
        /// Optional description.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
    },
}

/// A2A v0.3.0 `AgentCard` schema representation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct V03AgentCard {
    /// Protocol version string (always `"0.3.0"` when exported).
    #[serde(default = "default_v03_protocol_version")]
    pub protocol_version: String,
    /// Human-readable agent name.
    pub name: String,
    /// Human-readable agent description.
    pub description: String,
    /// Preferred endpoint URL.
    pub url: String,
    /// Transport protocol exposed at `url` (defaults to `"JSONRPC"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_transport: Option<String>,
    /// Additional supported transport + URL interfaces.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_interfaces: Vec<V03AgentInterface>,
    /// Optional provider metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<AgentProvider>,
    /// Optional icon URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_url: Option<String>,
    /// Agent version string.
    pub version: String,
    /// Optional documentation URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub documentation_url: Option<String>,
    /// Agent capabilities.
    pub capabilities: V03AgentCapabilities,
    /// Named security schemes (`OpenAPI` 3.0 tagged format).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub security_schemes: BTreeMap<String, V03SecurityScheme>,
    /// Security requirement list (`[{ scheme: [scopes] }]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub security: Vec<BTreeMap<String, Vec<String>>>,
    /// Default input MIME types.
    pub default_input_modes: Vec<String>,
    /// Default output MIME types.
    pub default_output_modes: Vec<String>,
    /// Agent skills.
    pub skills: Vec<V03AgentSkill>,
    /// Legacy extended card capability flag (also accepts transitional `supportsExtendedAgentCard`).
    #[serde(
        default,
        alias = "supportsExtendedAgentCard",
        skip_serializing_if = "Option::is_none"
    )]
    pub supports_authenticated_extended_card: Option<bool>,
    /// JWS signatures computed specifically over this v0.3.0 card schema.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<AgentCardSignature>,
}

fn default_v03_protocol_version() -> String {
    "0.3.0".to_owned()
}

/// Normalize a protocol version string such as `"0.3.0"` or `"1.0.1"` to `"Major.Minor"`.
pub fn normalize_protocol_version(raw: &str) -> String {
    let trimmed = raw.trim();
    let mut parts = trimmed.split('.');
    match (parts.next(), parts.next()) {
        (Some(major), Some(minor))
            if !major.is_empty()
                && !minor.is_empty()
                && major.bytes().all(|byte| byte.is_ascii_digit())
                && minor.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            format!("{major}.{minor}")
        }
        _ => trimmed.to_owned(),
    }
}

/// Maximum cumulative expanded v1.0.1 `SecurityRequirement` entries produced across a v0.3.0
/// Agent Card and its skills (bounds `4^N` multi-flow `OAuth2` Cartesian expansion per `CS-37`).
pub const MAX_EXPANDED_SECURITY_REQUIREMENTS: usize = 256;

fn v03_security_list_to_v1(
    items: Vec<BTreeMap<String, Vec<String>>>,
    expanded_schemes: &BTreeMap<String, Vec<String>>,
    remaining_budget: &mut usize,
) -> Result<Vec<SecurityRequirement>, A2aError> {
    if items.len() > *remaining_budget {
        return Err(A2aError::codec(format!(
            "v0.3.0 security requirements exceed maximum of {MAX_EXPANDED_SECURITY_REQUIREMENTS} expanded combinations"
        )));
    }
    let mut out = Vec::with_capacity(items.len());
    for entry in items {
        let mut combinations: Vec<BTreeMap<String, StringList>> = vec![BTreeMap::new()];
        for (name, scopes) in entry {
            let candidates = expanded_schemes
                .get(&name)
                .cloned()
                .unwrap_or_else(|| vec![name]);
            let next_len = combinations
                .len()
                .checked_mul(candidates.len())
                .filter(|len| *len <= *remaining_budget)
                .ok_or_else(|| {
                    A2aError::codec(format!(
                        "v0.3.0 security requirement expansion exceeds maximum of {MAX_EXPANDED_SECURITY_REQUIREMENTS} combinations"
                    ))
                })?;
            let mut next_combinations = Vec::with_capacity(next_len);
            for base in &combinations {
                for candidate in &candidates {
                    let mut extended = base.clone();
                    extended.insert(
                        candidate.clone(),
                        StringList {
                            list: scopes.clone(),
                        },
                    );
                    next_combinations.push(extended);
                }
            }
            combinations = next_combinations;
        }
        *remaining_budget = remaining_budget
            .checked_sub(combinations.len())
            .ok_or_else(|| {
                A2aError::codec(format!(
                    "v0.3.0 security requirements exceed maximum of {MAX_EXPANDED_SECURITY_REQUIREMENTS} expanded combinations"
                ))
            })?;
        for schemes in combinations {
            out.push(SecurityRequirement { schemes });
        }
    }
    Ok(out)
}

fn v1_security_list_to_v03(
    items: &[SecurityRequirement],
    omitted_schemes: &BTreeSet<String>,
) -> Vec<BTreeMap<String, Vec<String>>> {
    items
        .iter()
        .filter(|req| {
            !req.schemes
                .keys()
                .any(|name| omitted_schemes.contains(name))
        })
        .map(|req| {
            req.schemes
                .iter()
                .map(|(name, list)| (name.clone(), list.list.clone()))
                .collect()
        })
        .collect()
}

impl TryFrom<V03OAuthFlows> for OAuthFlows {
    type Error = A2aError;

    fn try_from(flows: V03OAuthFlows) -> Result<Self, Self::Error> {
        let mut expanded = flows.into_v1_flows();
        match expanded.len() {
            0 => Err(A2aError::codec(
                "v0.3.0 OAuthFlows must declare at least one supported OAuth 2.0 flow",
            )),
            1 => expanded
                .pop()
                .map(|(_, flow)| flow)
                .ok_or_else(|| A2aError::codec("empty expanded OAuthFlows")),
            count => Err(A2aError::codec(format!(
                "v0.3.0 OAuthFlows declares {count} flows; cannot collapse to a single v1.0.1 OAuthFlows oneof without loss (use v03_card_to_v1)"
            ))),
        }
    }
}

impl TryFrom<&OAuthFlows> for V03OAuthFlows {
    type Error = A2aError;

    fn try_from(flows: &OAuthFlows) -> Result<Self, Self::Error> {
        let mut out = Self::default();
        match flows {
            OAuthFlows::AuthorizationCode(cfg) => {
                out.authorization_code = Some(V03AuthorizationCodeOAuthFlow::from(cfg));
            }
            OAuthFlows::ClientCredentials(cfg) => out.client_credentials = Some(cfg.clone()),
            OAuthFlows::Implicit(cfg) => out.implicit = Some(cfg.clone()),
            OAuthFlows::Password(cfg) => out.password = Some(cfg.clone()),
            OAuthFlows::DeviceCode(_) => {
                return Err(A2aError::codec(
                    "OAuthFlows::DeviceCode is a v1.0.1-only flow and cannot be represented in v0.3.0",
                ));
            }
        }
        Ok(out)
    }
}

impl TryFrom<V03SecurityScheme> for SecurityScheme {
    type Error = A2aError;

    fn try_from(scheme: V03SecurityScheme) -> Result<Self, Self::Error> {
        Ok(match scheme {
            V03SecurityScheme::ApiKey {
                description,
                location,
                name,
            } => Self::ApiKey(ApiKeySecurityScheme {
                description,
                location,
                name,
            }),
            V03SecurityScheme::Http {
                description,
                scheme,
                bearer_format,
            } => Self::HttpAuth(HttpAuthSecurityScheme {
                description,
                scheme,
                bearer_format,
            }),
            V03SecurityScheme::OAuth2 {
                description,
                flows,
                oauth2_metadata_url,
            } => Self::OAuth2(OAuth2SecurityScheme {
                description,
                flows: OAuthFlows::try_from(*flows)?,
                oauth2_metadata_url,
            }),
            V03SecurityScheme::OpenIdConnect {
                description,
                open_id_connect_url,
            } => Self::OpenIdConnect(OpenIdConnectSecurityScheme {
                description,
                open_id_connect_url,
            }),
            V03SecurityScheme::MutualTls { description } => {
                Self::MutualTls(MutualTlsSecurityScheme { description })
            }
        })
    }
}

impl TryFrom<&SecurityScheme> for V03SecurityScheme {
    type Error = A2aError;

    fn try_from(scheme: &SecurityScheme) -> Result<Self, Self::Error> {
        Ok(match scheme {
            SecurityScheme::ApiKey(cfg) => Self::ApiKey {
                description: cfg.description.clone(),
                location: cfg.location.clone(),
                name: cfg.name.clone(),
            },
            SecurityScheme::HttpAuth(cfg) => Self::Http {
                description: cfg.description.clone(),
                scheme: cfg.scheme.clone(),
                bearer_format: cfg.bearer_format.clone(),
            },
            SecurityScheme::OAuth2(cfg) => Self::OAuth2 {
                description: cfg.description.clone(),
                flows: Box::new(V03OAuthFlows::try_from(&cfg.flows)?),
                oauth2_metadata_url: cfg.oauth2_metadata_url.clone(),
            },
            SecurityScheme::OpenIdConnect(cfg) => Self::OpenIdConnect {
                description: cfg.description.clone(),
                open_id_connect_url: cfg.open_id_connect_url.clone(),
            },
            SecurityScheme::MutualTls(cfg) => Self::MutualTls {
                description: cfg.description.clone(),
            },
        })
    }
}

/// Convert a v0.3.0 [`V03AgentCard`] into the canonical v1.0.1 [`AgentCard`].
///
/// - Multi-flow v0.3.0 `OAuthFlows` are expanded into distinct v1.0.1 `securitySchemes` entries
///   and corresponding OR-alternatives in `securityRequirements` without silent flow loss.
/// - Detached v0.3.0 `signatures` are cleared because JWS signatures computed over the v0.3.0
///   wire schema cannot verify against the incompatible v1.0.1 schema.
pub fn v03_card_to_v1(card: V03AgentCard) -> Result<AgentCard, A2aError> {
    if card.url.trim().is_empty() {
        return Err(A2aError::invalid_field(
            "url",
            "v0.3.0 AgentCard.url must not be empty",
        ));
    }
    let proto_version = normalize_protocol_version(&card.protocol_version);
    let primary_binding = card
        .preferred_transport
        .filter(|val| !val.trim().is_empty())
        .unwrap_or_else(|| PROTOCOL_BINDING_JSONRPC.to_owned());

    let mut supported_interfaces = Vec::new();
    let mut seen = BTreeSet::new();

    seen.insert((card.url.clone(), primary_binding.clone()));
    supported_interfaces.push(AgentInterface {
        url: card.url,
        protocol_binding: primary_binding,
        tenant: None,
        protocol_version: proto_version.clone(),
    });

    for iface in card.additional_interfaces {
        if seen.insert((iface.url.clone(), iface.transport.clone())) {
            supported_interfaces.push(AgentInterface {
                url: iface.url,
                protocol_binding: iface.transport,
                tenant: None,
                protocol_version: proto_version.clone(),
            });
        }
    }

    let existing_keys: BTreeSet<String> = card.security_schemes.keys().cloned().collect();
    let mut security_schemes = BTreeMap::new();
    let mut expanded_map: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for (name, scheme) in card.security_schemes {
        if let V03SecurityScheme::OAuth2 {
            description,
            flows,
            oauth2_metadata_url,
        } = scheme
        {
            let flow_list = flows.into_v1_flows();
            if flow_list.is_empty() {
                return Err(A2aError::codec(
                    "v0.3.0 OAuthFlows must declare at least one supported OAuth 2.0 flow",
                ));
            }
            let mut mapped_names = Vec::with_capacity(flow_list.len());
            for (idx, (suffix, flow)) in flow_list.into_iter().enumerate() {
                let target_key = if idx == 0 {
                    name.clone()
                } else {
                    let mut candidate = format!("{name}_{suffix}");
                    let mut counter = 2_u32;
                    while existing_keys.contains(&candidate)
                        || security_schemes.contains_key(&candidate)
                    {
                        candidate = format!("{name}_{suffix}_{counter}");
                        counter = counter.saturating_add(1);
                    }
                    candidate
                };
                security_schemes.insert(
                    target_key.clone(),
                    SecurityScheme::OAuth2(OAuth2SecurityScheme {
                        description: description.clone(),
                        flows: flow,
                        oauth2_metadata_url: oauth2_metadata_url.clone(),
                    }),
                );
                mapped_names.push(target_key);
            }
            if mapped_names.len() > 1 {
                expanded_map.insert(name, mapped_names);
            }
        } else {
            security_schemes.insert(name, SecurityScheme::try_from(scheme)?);
        }
    }

    let mut remaining_budget = MAX_EXPANDED_SECURITY_REQUIREMENTS;
    let security_requirements =
        v03_security_list_to_v1(card.security, &expanded_map, &mut remaining_budget)?;
    let skills = card
        .skills
        .into_iter()
        .map(|skill| {
            let skill_security =
                v03_security_list_to_v1(skill.security, &expanded_map, &mut remaining_budget)?;
            Ok(AgentSkill {
                id: skill.id,
                name: skill.name,
                description: skill.description,
                tags: skill.tags,
                examples: skill.examples,
                input_modes: skill.input_modes,
                output_modes: skill.output_modes,
                security_requirements: skill_security,
            })
        })
        .collect::<Result<Vec<_>, A2aError>>()?;

    Ok(AgentCard {
        name: card.name,
        description: card.description,
        supported_interfaces,
        provider: card.provider,
        version: card.version,
        documentation_url: card.documentation_url,
        capabilities: AgentCapabilities {
            streaming: card.capabilities.streaming,
            push_notifications: card.capabilities.push_notifications,
            extensions: card.capabilities.extensions,
            extended_agent_card: card.supports_authenticated_extended_card,
        },
        security_schemes,
        security_requirements,
        default_input_modes: card.default_input_modes,
        default_output_modes: card.default_output_modes,
        skills,
        // Never copy incompatible v0.3.0 JWS signatures onto the canonical v1.0.1 schema.
        signatures: Vec::new(),
        icon_url: card.icon_url,
    })
}

/// Emit a v0.3.0 [`V03AgentCard`] from a canonical v1.0.1 [`AgentCard`].
///
/// - Selects the primary interface preferring v0.3 JSON-RPC, then any v0.3 interface, then
///   JSON-RPC, before falling back to `supportedInterfaces[0]`.
/// - Always emits `protocolVersion: "0.3.0"`.
/// - Deduplicates `additionalInterfaces` by `(url, transport)`.
/// - Strips v1.0.1-only OAuth fields (`deviceCode` schemes and `pkceRequired`).
/// - Clears detached v1.0.1 `signatures` because they cannot verify against the v0.3.0 schema.
pub fn v1_card_to_v03(card: &AgentCard) -> Result<V03AgentCard, A2aError> {
    let primary = select_v03_primary_interface(&card.supported_interfaces).ok_or_else(|| {
        A2aError::invalid_field(
            "supportedInterfaces",
            "AgentCard must declare at least one supported interface for v0.3.0 export",
        )
    })?;

    let mut additional_interfaces = Vec::new();
    let mut seen = BTreeSet::new();
    if seen.insert((primary.url.clone(), primary.protocol_binding.clone())) {
        additional_interfaces.push(V03AgentInterface {
            url: primary.url.clone(),
            transport: primary.protocol_binding.clone(),
        });
    }
    for iface in &card.supported_interfaces {
        if seen.insert((iface.url.clone(), iface.protocol_binding.clone())) {
            additional_interfaces.push(V03AgentInterface {
                url: iface.url.clone(),
                transport: iface.protocol_binding.clone(),
            });
        }
    }

    let mut security_schemes = BTreeMap::new();
    let mut omitted_schemes = BTreeSet::new();
    for (name, scheme) in &card.security_schemes {
        match V03SecurityScheme::try_from(scheme) {
            Ok(v03_scheme) => {
                security_schemes.insert(name.clone(), v03_scheme);
            }
            Err(_) => {
                // Omit v1.0-only schemes (e.g. DeviceCode-only OAuth2) rather than leaking
                // schema-invalid fields onto the v0.3.0 Agent Card.
                omitted_schemes.insert(name.clone());
            }
        }
    }

    let skills = card
        .skills
        .iter()
        .map(|skill| V03AgentSkill {
            id: skill.id.clone(),
            name: skill.name.clone(),
            description: skill.description.clone(),
            tags: skill.tags.clone(),
            examples: skill.examples.clone(),
            input_modes: skill.input_modes.clone(),
            output_modes: skill.output_modes.clone(),
            security: v1_security_list_to_v03(&skill.security_requirements, &omitted_schemes),
        })
        .collect();

    Ok(V03AgentCard {
        protocol_version: default_v03_protocol_version(),
        name: card.name.clone(),
        description: card.description.clone(),
        url: primary.url.clone(),
        preferred_transport: Some(primary.protocol_binding.clone()),
        additional_interfaces,
        provider: card.provider.clone(),
        icon_url: card.icon_url.clone(),
        version: card.version.clone(),
        documentation_url: card.documentation_url.clone(),
        capabilities: V03AgentCapabilities {
            streaming: card.capabilities.streaming,
            push_notifications: card.capabilities.push_notifications,
            state_transition_history: None,
            extensions: card.capabilities.extensions.clone(),
        },
        security_schemes,
        security: v1_security_list_to_v03(&card.security_requirements, &omitted_schemes),
        default_input_modes: card.default_input_modes.clone(),
        default_output_modes: card.default_output_modes.clone(),
        skills,
        supports_authenticated_extended_card: card.capabilities.extended_agent_card,
        // Never copy incompatible v1.0.1 JWS signatures onto the v0.3.0 wire schema.
        signatures: Vec::new(),
    })
}

fn select_v03_primary_interface(interfaces: &[AgentInterface]) -> Option<&AgentInterface> {
    interfaces
        .iter()
        .find(|iface| {
            normalize_protocol_version(&iface.protocol_version) == "0.3"
                && iface.protocol_binding == PROTOCOL_BINDING_JSONRPC
        })
        .or_else(|| {
            interfaces
                .iter()
                .find(|iface| normalize_protocol_version(&iface.protocol_version) == "0.3")
        })
        .or_else(|| {
            interfaces
                .iter()
                .find(|iface| iface.protocol_binding == PROTOCOL_BINDING_JSONRPC)
        })
        .or_else(|| interfaces.first())
}

/// Detected Agent Card wire schema version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectedCardVersion {
    /// Canonical A2A v1.0.x card (`supportedInterfaces`).
    V1,
    /// Legacy A2A v0.3.0 card (`url` / `additionalInterfaces`).
    V03,
}

/// Parse an Agent Card JSON document from either v1.0.1 or v0.3.0 and normalize to canonical
/// v1.0.1 [`AgentCard`].
pub fn parse_agent_card_any_version(
    json: &str,
) -> Result<(AgentCard, DetectedCardVersion), A2aError> {
    let raw: serde_json::Value = serde_json::from_str(json).map_err(|err| A2aError::JsonParse {
        message: err.to_string(),
    })?;
    let Some(obj) = raw.as_object() else {
        return Err(A2aError::InvalidRequest {
            message: "AgentCard JSON must be an object".to_owned(),
        });
    };

    if obj.contains_key("supportedInterfaces") {
        let mut card: AgentCard = serde_json::from_value(raw.clone())
            .map_err(|err| A2aError::codec(format!("invalid v1.0.1 AgentCard: {err}")))?;
        // Transitional Appendix A.2.2 fallback if top-level supportsExtendedAgentCard was present.
        if card.capabilities.extended_agent_card.is_none() {
            if let Some(flag) = obj
                .get("supportsExtendedAgentCard")
                .or_else(|| obj.get("supportsAuthenticatedExtendedCard"))
                .and_then(serde_json::Value::as_bool)
            {
                card.capabilities.extended_agent_card = Some(flag);
            }
        }
        // Transitional fallback for stale `security` array if `securityRequirements` was empty.
        if card.security_requirements.is_empty() {
            if let Some(legacy_sec) = obj.get("security") {
                if let Ok(parsed) =
                    serde_json::from_value::<Vec<BTreeMap<String, Vec<String>>>>(legacy_sec.clone())
                {
                    let mut budget = MAX_EXPANDED_SECURITY_REQUIREMENTS;
                    card.security_requirements =
                        v03_security_list_to_v1(parsed, &BTreeMap::new(), &mut budget)?;
                }
            }
        }
        Ok((card, DetectedCardVersion::V1))
    } else if obj.contains_key("url") {
        let legacy: V03AgentCard = serde_json::from_value(raw)
            .map_err(|err| A2aError::codec(format!("invalid v0.3.0 AgentCard: {err}")))?;
        let normalized = v03_card_to_v1(legacy)?;
        Ok((normalized, DetectedCardVersion::V03))
    } else {
        Err(A2aError::invalid_field(
            "supportedInterfaces",
            "AgentCard must contain either v1.0.1 `supportedInterfaces` or v0.3.0 `url`",
        ))
    }
}
