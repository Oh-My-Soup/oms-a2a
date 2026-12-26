//! Bidirectional protobuf wire conversions for Agent Discovery (`AgentCard`) and security
//! scheme/flow structures.

use std::collections::BTreeMap;

use crate::{
    error::A2aError,
    model::{
        AgentCapabilities, AgentCard, AgentCardSignature, AgentExtension, AgentInterface,
        AgentProvider, AgentSkill, ApiKeySecurityScheme, AuthorizationCodeOAuthFlow,
        ClientCredentialsOAuthFlow, DeviceCodeOAuthFlow, ExtensionUri, HttpAuthSecurityScheme,
        ImplicitOAuthFlow, MutualTlsSecurityScheme, OAuth2SecurityScheme, OAuthFlows,
        OpenIdConnectSecurityScheme, PasswordOAuthFlow, SecurityRequirement, SecurityScheme,
        StringList,
    },
    proto::{
        convert_core::{codec_err, non_empty_opt, opt_str_owned, parse_opt_tenant},
        messages::{
            ProtoAgentCapabilities, ProtoAgentCard, ProtoAgentCardSignature, ProtoAgentExtension,
            ProtoAgentInterface, ProtoAgentProvider, ProtoAgentSkill, ProtoApiKeySecurityScheme,
            ProtoAuthorizationCodeOAuthFlow, ProtoClientCredentialsOAuthFlow,
            ProtoDeviceCodeOAuthFlow, ProtoHttpAuthSecurityScheme, ProtoImplicitOAuthFlow,
            ProtoMutualTlsSecurityScheme, ProtoOAuth2SecurityScheme, ProtoOAuthFlowKind,
            ProtoOAuthFlows, ProtoOpenIdConnectSecurityScheme, ProtoPasswordOAuthFlow,
            ProtoSecurityRequirement, ProtoSecurityScheme, ProtoSecuritySchemeKind,
            ProtoStringList,
        },
        well_known::{metadata_to_proto_struct, proto_struct_to_metadata},
    },
};

impl From<&SecurityRequirement> for ProtoSecurityRequirement {
    fn from(req: &SecurityRequirement) -> Self {
        let schemes = req
            .schemes
            .iter()
            .map(|(key, list)| {
                (
                    key.clone(),
                    ProtoStringList {
                        list: list.list.clone(),
                    },
                )
            })
            .collect();
        Self { schemes }
    }
}

impl From<ProtoSecurityRequirement> for SecurityRequirement {
    fn from(proto: ProtoSecurityRequirement) -> Self {
        let schemes = proto
            .schemes
            .into_iter()
            .map(|(key, list)| (key, StringList { list: list.list }))
            .collect();
        Self { schemes }
    }
}

impl From<&OAuthFlows> for ProtoOAuthFlows {
    fn from(flows: &OAuthFlows) -> Self {
        let flow = match flows {
            OAuthFlows::AuthorizationCode(cfg) => {
                ProtoOAuthFlowKind::AuthorizationCode(ProtoAuthorizationCodeOAuthFlow {
                    authorization_url: cfg.authorization_url.clone(),
                    token_url: cfg.token_url.clone(),
                    refresh_url: cfg.refresh_url.clone().unwrap_or_default(),
                    scopes: cfg.scopes.clone(),
                    pkce_required: cfg.pkce_required,
                })
            }
            OAuthFlows::ClientCredentials(cfg) => {
                ProtoOAuthFlowKind::ClientCredentials(ProtoClientCredentialsOAuthFlow {
                    token_url: cfg.token_url.clone(),
                    refresh_url: cfg.refresh_url.clone().unwrap_or_default(),
                    scopes: cfg.scopes.clone(),
                })
            }
            OAuthFlows::Implicit(cfg) => ProtoOAuthFlowKind::Implicit(ProtoImplicitOAuthFlow {
                authorization_url: cfg.authorization_url.clone(),
                refresh_url: cfg.refresh_url.clone().unwrap_or_default(),
                scopes: cfg.scopes.clone(),
            }),
            OAuthFlows::Password(cfg) => ProtoOAuthFlowKind::Password(ProtoPasswordOAuthFlow {
                token_url: cfg.token_url.clone(),
                refresh_url: cfg.refresh_url.clone().unwrap_or_default(),
                scopes: cfg.scopes.clone(),
            }),
            OAuthFlows::DeviceCode(cfg) => {
                ProtoOAuthFlowKind::DeviceCode(ProtoDeviceCodeOAuthFlow {
                    device_authorization_url: cfg.device_authorization_url.clone(),
                    token_url: cfg.token_url.clone(),
                    refresh_url: cfg.refresh_url.clone().unwrap_or_default(),
                    scopes: cfg.scopes.clone(),
                })
            }
        };
        Self { flow: Some(flow) }
    }
}

impl TryFrom<ProtoOAuthFlows> for OAuthFlows {
    type Error = A2aError;

    fn try_from(proto: ProtoOAuthFlows) -> Result<Self, Self::Error> {
        let flow = proto
            .flow
            .ok_or_else(|| codec_err("ProtoOAuthFlows.flow oneof must be set"))?;
        Ok(match flow {
            ProtoOAuthFlowKind::AuthorizationCode(cfg) => {
                Self::AuthorizationCode(AuthorizationCodeOAuthFlow {
                    authorization_url: cfg.authorization_url,
                    token_url: cfg.token_url,
                    refresh_url: non_empty_opt(cfg.refresh_url),
                    scopes: cfg.scopes,
                    pkce_required: cfg.pkce_required,
                })
            }
            ProtoOAuthFlowKind::ClientCredentials(cfg) => {
                Self::ClientCredentials(ClientCredentialsOAuthFlow {
                    token_url: cfg.token_url,
                    refresh_url: non_empty_opt(cfg.refresh_url),
                    scopes: cfg.scopes,
                })
            }
            ProtoOAuthFlowKind::Implicit(cfg) => Self::Implicit(ImplicitOAuthFlow {
                authorization_url: cfg.authorization_url,
                refresh_url: non_empty_opt(cfg.refresh_url),
                scopes: cfg.scopes,
            }),
            ProtoOAuthFlowKind::Password(cfg) => Self::Password(PasswordOAuthFlow {
                token_url: cfg.token_url,
                refresh_url: non_empty_opt(cfg.refresh_url),
                scopes: cfg.scopes,
            }),
            ProtoOAuthFlowKind::DeviceCode(cfg) => Self::DeviceCode(DeviceCodeOAuthFlow {
                device_authorization_url: cfg.device_authorization_url,
                token_url: cfg.token_url,
                refresh_url: non_empty_opt(cfg.refresh_url),
                scopes: cfg.scopes,
            }),
        })
    }
}

impl From<&SecurityScheme> for ProtoSecurityScheme {
    fn from(scheme: &SecurityScheme) -> Self {
        let kind = match scheme {
            SecurityScheme::ApiKey(cfg) => {
                ProtoSecuritySchemeKind::ApiKey(ProtoApiKeySecurityScheme {
                    description: cfg.description.clone().unwrap_or_default(),
                    location: cfg.location.clone(),
                    name: cfg.name.clone(),
                })
            }
            SecurityScheme::HttpAuth(cfg) => {
                ProtoSecuritySchemeKind::HttpAuth(ProtoHttpAuthSecurityScheme {
                    description: cfg.description.clone().unwrap_or_default(),
                    scheme: cfg.scheme.clone(),
                    bearer_format: cfg.bearer_format.clone().unwrap_or_default(),
                })
            }
            SecurityScheme::OAuth2(cfg) => {
                ProtoSecuritySchemeKind::OAuth2(ProtoOAuth2SecurityScheme {
                    description: cfg.description.clone().unwrap_or_default(),
                    flows: Some(ProtoOAuthFlows::from(&cfg.flows)),
                    oauth2_metadata_url: cfg.oauth2_metadata_url.clone().unwrap_or_default(),
                })
            }
            SecurityScheme::OpenIdConnect(cfg) => {
                ProtoSecuritySchemeKind::OpenIdConnect(ProtoOpenIdConnectSecurityScheme {
                    description: cfg.description.clone().unwrap_or_default(),
                    open_id_connect_url: cfg.open_id_connect_url.clone(),
                })
            }
            SecurityScheme::MutualTls(cfg) => {
                ProtoSecuritySchemeKind::MutualTls(ProtoMutualTlsSecurityScheme {
                    description: cfg.description.clone().unwrap_or_default(),
                })
            }
        };
        Self { scheme: Some(kind) }
    }
}

impl TryFrom<ProtoSecurityScheme> for SecurityScheme {
    type Error = A2aError;

    fn try_from(proto: ProtoSecurityScheme) -> Result<Self, Self::Error> {
        let scheme = proto
            .scheme
            .ok_or_else(|| codec_err("ProtoSecurityScheme.scheme oneof must be set"))?;
        Ok(match scheme {
            ProtoSecuritySchemeKind::ApiKey(cfg) => Self::ApiKey(ApiKeySecurityScheme {
                description: non_empty_opt(cfg.description),
                location: cfg.location,
                name: cfg.name,
            }),
            ProtoSecuritySchemeKind::HttpAuth(cfg) => Self::HttpAuth(HttpAuthSecurityScheme {
                description: non_empty_opt(cfg.description),
                scheme: cfg.scheme,
                bearer_format: non_empty_opt(cfg.bearer_format),
            }),
            ProtoSecuritySchemeKind::OAuth2(cfg) => Self::OAuth2(OAuth2SecurityScheme {
                description: non_empty_opt(cfg.description),
                flows: cfg
                    .flows
                    .ok_or_else(|| codec_err("ProtoOAuth2SecurityScheme.flows is required"))
                    .and_then(OAuthFlows::try_from)?,
                oauth2_metadata_url: non_empty_opt(cfg.oauth2_metadata_url),
            }),
            ProtoSecuritySchemeKind::OpenIdConnect(cfg) => {
                Self::OpenIdConnect(OpenIdConnectSecurityScheme {
                    description: non_empty_opt(cfg.description),
                    open_id_connect_url: cfg.open_id_connect_url,
                })
            }
            ProtoSecuritySchemeKind::MutualTls(cfg) => Self::MutualTls(MutualTlsSecurityScheme {
                description: non_empty_opt(cfg.description),
            }),
        })
    }
}

impl TryFrom<&AgentCard> for ProtoAgentCard {
    type Error = A2aError;

    fn try_from(card: &AgentCard) -> Result<Self, Self::Error> {
        let supported_interfaces = card
            .supported_interfaces
            .iter()
            .map(|iface| ProtoAgentInterface {
                url: iface.url.clone(),
                protocol_binding: iface.protocol_binding.clone(),
                tenant: opt_str_owned(iface.tenant.as_ref()),
                protocol_version: iface.protocol_version.clone(),
            })
            .collect();
        let provider = card.provider.as_ref().map(|prov| ProtoAgentProvider {
            url: prov.url.clone(),
            organization: prov.organization.clone(),
        });
        let extensions = card
            .capabilities
            .extensions
            .iter()
            .map(|ext| {
                let params = ext
                    .params
                    .as_ref()
                    .map(metadata_to_proto_struct)
                    .transpose()
                    .map_err(codec_err)?;
                Ok(ProtoAgentExtension {
                    uri: ext.uri.as_str().to_owned(),
                    description: ext.description.clone().unwrap_or_default(),
                    required: ext.required,
                    params,
                })
            })
            .collect::<Result<Vec<_>, A2aError>>()?;
        let capabilities = Some(ProtoAgentCapabilities {
            streaming: card.capabilities.streaming,
            push_notifications: card.capabilities.push_notifications,
            extensions,
            extended_agent_card: card.capabilities.extended_agent_card,
        });
        let security_schemes = card
            .security_schemes
            .iter()
            .map(|(name, scheme)| (name.clone(), ProtoSecurityScheme::from(scheme)))
            .collect();
        let security_requirements = card
            .security_requirements
            .iter()
            .map(ProtoSecurityRequirement::from)
            .collect();
        let skills = card
            .skills
            .iter()
            .map(|skill| ProtoAgentSkill {
                id: skill.id.clone(),
                name: skill.name.clone(),
                description: skill.description.clone(),
                tags: skill.tags.clone(),
                examples: skill.examples.clone(),
                input_modes: skill.input_modes.clone(),
                output_modes: skill.output_modes.clone(),
                security_requirements: skill
                    .security_requirements
                    .iter()
                    .map(ProtoSecurityRequirement::from)
                    .collect(),
            })
            .collect();
        let signatures = card
            .signatures
            .iter()
            .map(|sig| {
                let header = sig
                    .header
                    .as_ref()
                    .map(metadata_to_proto_struct)
                    .transpose()
                    .map_err(codec_err)?;
                Ok(ProtoAgentCardSignature {
                    protected: sig.protected.clone(),
                    signature: sig.signature.clone(),
                    header,
                })
            })
            .collect::<Result<Vec<_>, A2aError>>()?;

        Ok(Self {
            name: card.name.clone(),
            description: card.description.clone(),
            supported_interfaces,
            provider,
            version: card.version.clone(),
            documentation_url: card.documentation_url.clone(),
            capabilities,
            security_schemes,
            security_requirements,
            default_input_modes: card.default_input_modes.clone(),
            default_output_modes: card.default_output_modes.clone(),
            skills,
            signatures,
            icon_url: card.icon_url.clone(),
        })
    }
}

impl TryFrom<ProtoAgentCard> for AgentCard {
    type Error = A2aError;

    fn try_from(proto: ProtoAgentCard) -> Result<Self, Self::Error> {
        let supported_interfaces = proto
            .supported_interfaces
            .into_iter()
            .map(|iface| {
                Ok(AgentInterface {
                    url: iface.url,
                    protocol_binding: iface.protocol_binding,
                    tenant: parse_opt_tenant(iface.tenant)?,
                    protocol_version: iface.protocol_version,
                })
            })
            .collect::<Result<Vec<_>, A2aError>>()?;
        let provider = proto.provider.map(|prov| AgentProvider {
            url: prov.url,
            organization: prov.organization,
        });
        let proto_caps = proto
            .capabilities
            .ok_or_else(|| codec_err("ProtoAgentCard.capabilities is required"))?;
        let extensions = proto_caps
            .extensions
            .into_iter()
            .map(|ext| {
                let uri = ExtensionUri::new(ext.uri).map_err(|err| codec_err(err.to_string()))?;
                let params = ext
                    .params
                    .as_ref()
                    .map(proto_struct_to_metadata)
                    .transpose()
                    .map_err(codec_err)?;
                Ok(AgentExtension {
                    uri,
                    description: non_empty_opt(ext.description),
                    required: ext.required,
                    params,
                })
            })
            .collect::<Result<Vec<_>, A2aError>>()?;
        let capabilities = AgentCapabilities {
            streaming: proto_caps.streaming,
            push_notifications: proto_caps.push_notifications,
            extensions,
            extended_agent_card: proto_caps.extended_agent_card,
        };
        let mut security_schemes = BTreeMap::new();
        for (name, scheme) in proto.security_schemes {
            security_schemes.insert(name, SecurityScheme::try_from(scheme)?);
        }
        let security_requirements = proto
            .security_requirements
            .into_iter()
            .map(SecurityRequirement::from)
            .collect();
        let skills = proto
            .skills
            .into_iter()
            .map(|skill| AgentSkill {
                id: skill.id,
                name: skill.name,
                description: skill.description,
                tags: skill.tags,
                examples: skill.examples,
                input_modes: skill.input_modes,
                output_modes: skill.output_modes,
                security_requirements: skill
                    .security_requirements
                    .into_iter()
                    .map(SecurityRequirement::from)
                    .collect(),
            })
            .collect();
        let signatures = proto
            .signatures
            .into_iter()
            .map(|sig| {
                let header = sig
                    .header
                    .as_ref()
                    .map(proto_struct_to_metadata)
                    .transpose()
                    .map_err(codec_err)?;
                Ok(AgentCardSignature {
                    protected: sig.protected,
                    signature: sig.signature,
                    header,
                })
            })
            .collect::<Result<Vec<_>, A2aError>>()?;

        Ok(Self {
            name: proto.name,
            description: proto.description,
            supported_interfaces,
            provider,
            version: proto.version,
            documentation_url: proto.documentation_url,
            capabilities,
            security_schemes,
            security_requirements,
            default_input_modes: proto.default_input_modes,
            default_output_modes: proto.default_output_modes,
            skills,
            signatures,
            icon_url: proto.icon_url,
        })
    }
}
