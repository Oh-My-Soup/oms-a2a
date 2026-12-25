//! Security scheme, OAuth flow, security requirement, and push-notification authentication
//! definitions matching `lf.a2a.v1` and `ProtoJSON` serialization.

use std::{collections::BTreeMap, fmt};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::model::{ids::SecretString, serde_helpers::deserialize_null_default};

/// Wrapper for repeated string values in `SecurityRequirement.schemes`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StringList {
    /// Individual string values (e.g. `OAuth2` scopes).
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub list: Vec<String>,
}

impl StringList {
    /// Construct a `StringList` from an iterator of strings.
    pub fn new(items: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            list: items.into_iter().map(Into::into).collect(),
        }
    }
}

/// Defines security requirements for an agent or skill (`lf.a2a.v1.SecurityRequirement`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityRequirement {
    /// Map of security scheme names to required scopes.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub schemes: BTreeMap<String, StringList>,
}

/// Discriminated union of `OpenAPI` 3.2 security schemes (`lf.a2a.v1.SecurityScheme`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityScheme {
    /// API key-based authentication (`apiKeySecurityScheme`).
    ApiKey(ApiKeySecurityScheme),
    /// HTTP authentication (`httpAuthSecurityScheme`).
    HttpAuth(HttpAuthSecurityScheme),
    /// OAuth 2.0 authentication (`oauth2SecurityScheme`).
    OAuth2(OAuth2SecurityScheme),
    /// `OpenID` Connect authentication (`openIdConnectSecurityScheme`).
    OpenIdConnect(OpenIdConnectSecurityScheme),
    /// Mutual TLS authentication (`mtlsSecurityScheme`).
    MutualTls(MutualTlsSecurityScheme),
}

impl Serialize for SecurityScheme {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        let mut map = serializer.serialize_map(Some(1))?;
        match self {
            Self::ApiKey(scheme) => map.serialize_entry("apiKeySecurityScheme", scheme)?,
            Self::HttpAuth(scheme) => map.serialize_entry("httpAuthSecurityScheme", scheme)?,
            Self::OAuth2(scheme) => map.serialize_entry("oauth2SecurityScheme", scheme)?,
            Self::OpenIdConnect(scheme) => {
                map.serialize_entry("openIdConnectSecurityScheme", scheme)?;
            }
            Self::MutualTls(scheme) => map.serialize_entry("mtlsSecurityScheme", scheme)?,
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for SecurityScheme {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct RawSecurityScheme {
            #[serde(rename = "apiKeySecurityScheme")]
            api_key: Option<ApiKeySecurityScheme>,
            #[serde(rename = "httpAuthSecurityScheme")]
            http_auth: Option<HttpAuthSecurityScheme>,
            #[serde(rename = "oauth2SecurityScheme")]
            oauth2: Option<OAuth2SecurityScheme>,
            #[serde(rename = "openIdConnectSecurityScheme")]
            open_id_connect: Option<OpenIdConnectSecurityScheme>,
            #[serde(rename = "mtlsSecurityScheme")]
            mtls: Option<MutualTlsSecurityScheme>,
        }

        let raw = RawSecurityScheme::deserialize(deserializer)?;
        let mut found: Option<Self> = None;

        let mut set_variant = |candidate: Self| -> Result<(), D::Error> {
            if found.is_some() {
                return Err(de::Error::custom(
                    "SecurityScheme must contain exactly one scheme variant",
                ));
            }
            found = Some(candidate);
            Ok(())
        };

        if let Some(val) = raw.api_key {
            set_variant(Self::ApiKey(val))?;
        }
        if let Some(val) = raw.http_auth {
            set_variant(Self::HttpAuth(val))?;
        }
        if let Some(val) = raw.oauth2 {
            set_variant(Self::OAuth2(val))?;
        }
        if let Some(val) = raw.open_id_connect {
            set_variant(Self::OpenIdConnect(val))?;
        }
        if let Some(val) = raw.mtls {
            set_variant(Self::MutualTls(val))?;
        }

        found.ok_or_else(|| {
            de::Error::custom("SecurityScheme must specify one of the five supported scheme fields")
        })
    }
}

/// API key authentication scheme (`lf.a2a.v1.APIKeySecurityScheme`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiKeySecurityScheme {
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Location of the API key: `"query"`, `"header"`, or `"cookie"`.
    #[serde(deserialize_with = "deserialize_null_default")]
    pub location: String,
    /// Name of the header, query parameter, or cookie.
    #[serde(deserialize_with = "deserialize_null_default")]
    pub name: String,
}

/// HTTP authentication scheme (`lf.a2a.v1.HTTPAuthSecurityScheme`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpAuthSecurityScheme {
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// IANA HTTP authentication scheme name (e.g. `"Bearer"`).
    #[serde(deserialize_with = "deserialize_null_default")]
    pub scheme: String,
    /// Optional bearer token format hint (e.g. `"JWT"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_format: Option<String>,
}

/// OAuth 2.0 security scheme (`lf.a2a.v1.OAuth2SecurityScheme`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OAuth2SecurityScheme {
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Supported OAuth 2.0 flow configuration.
    pub flows: OAuthFlows,
    /// Optional RFC 8414 OAuth 2.0 authorization server metadata URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth2_metadata_url: Option<String>,
}

/// `OpenID` Connect security scheme (`lf.a2a.v1.OpenIdConnectSecurityScheme`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenIdConnectSecurityScheme {
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// `OpenID` Connect Discovery URL.
    #[serde(deserialize_with = "deserialize_null_default")]
    pub open_id_connect_url: String,
}

/// Mutual TLS authentication scheme (`lf.a2a.v1.MutualTlsSecurityScheme`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MutualTlsSecurityScheme {
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Supported OAuth 2.0 flow union (`lf.a2a.v1.OAuthFlows`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OAuthFlows {
    /// Authorization Code flow (with optional PKCE requirement).
    AuthorizationCode(AuthorizationCodeOAuthFlow),
    /// Client Credentials flow.
    ClientCredentials(ClientCredentialsOAuthFlow),
    /// Deprecated Implicit flow retained for backwards compatibility.
    Implicit(ImplicitOAuthFlow),
    /// Deprecated Resource Owner Password flow retained for backwards compatibility.
    Password(PasswordOAuthFlow),
    /// Device Authorization Grant flow (RFC 8628).
    DeviceCode(DeviceCodeOAuthFlow),
}

impl Serialize for OAuthFlows {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        let mut map = serializer.serialize_map(Some(1))?;
        match self {
            Self::AuthorizationCode(flow) => map.serialize_entry("authorizationCode", flow)?,
            Self::ClientCredentials(flow) => map.serialize_entry("clientCredentials", flow)?,
            Self::Implicit(flow) => map.serialize_entry("implicit", flow)?,
            Self::Password(flow) => map.serialize_entry("password", flow)?,
            Self::DeviceCode(flow) => map.serialize_entry("deviceCode", flow)?,
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for OAuthFlows {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RawOAuthFlows {
            authorization_code: Option<AuthorizationCodeOAuthFlow>,
            client_credentials: Option<ClientCredentialsOAuthFlow>,
            implicit: Option<ImplicitOAuthFlow>,
            password: Option<PasswordOAuthFlow>,
            device_code: Option<DeviceCodeOAuthFlow>,
        }

        let raw = RawOAuthFlows::deserialize(deserializer)?;
        let mut found: Option<Self> = None;

        let mut set_variant = |candidate: Self| -> Result<(), D::Error> {
            if found.is_some() {
                return Err(de::Error::custom(
                    "OAuthFlows must contain exactly one flow variant",
                ));
            }
            found = Some(candidate);
            Ok(())
        };

        if let Some(val) = raw.authorization_code {
            set_variant(Self::AuthorizationCode(val))?;
        }
        if let Some(val) = raw.client_credentials {
            set_variant(Self::ClientCredentials(val))?;
        }
        if let Some(val) = raw.implicit {
            set_variant(Self::Implicit(val))?;
        }
        if let Some(val) = raw.password {
            set_variant(Self::Password(val))?;
        }
        if let Some(val) = raw.device_code {
            set_variant(Self::DeviceCode(val))?;
        }

        found.ok_or_else(|| de::Error::custom("OAuthFlows must specify exactly one flow"))
    }
}

/// Configuration for the OAuth 2.0 Authorization Code flow (`lf.a2a.v1.AuthorizationCodeOAuthFlow`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizationCodeOAuthFlow {
    /// Authorization endpoint URL.
    #[serde(deserialize_with = "deserialize_null_default")]
    pub authorization_url: String,
    /// Token endpoint URL.
    #[serde(deserialize_with = "deserialize_null_default")]
    pub token_url: String,
    /// Optional refresh token endpoint URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_url: Option<String>,
    /// Map of available OAuth scopes to human-readable descriptions (`REQUIRED`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub scopes: BTreeMap<String, String>,
    /// Whether PKCE (RFC 7636) is required for this flow.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub pkce_required: bool,
}

/// Configuration for the OAuth 2.0 Client Credentials flow
/// (`lf.a2a.v1.ClientCredentialsOAuthFlow`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientCredentialsOAuthFlow {
    /// Token endpoint URL.
    #[serde(deserialize_with = "deserialize_null_default")]
    pub token_url: String,
    /// Optional refresh token endpoint URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_url: Option<String>,
    /// Map of available OAuth scopes to human-readable descriptions (`REQUIRED`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub scopes: BTreeMap<String, String>,
}

/// Deprecated OAuth 2.0 Implicit flow (`lf.a2a.v1.ImplicitOAuthFlow`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImplicitOAuthFlow {
    /// Authorization endpoint URL.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub authorization_url: String,
    /// Optional refresh token endpoint URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_url: Option<String>,
    /// Map of available OAuth scopes to human-readable descriptions (optional; omitted when empty).
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub scopes: BTreeMap<String, String>,
}

/// Deprecated OAuth 2.0 Resource Owner Password flow (`lf.a2a.v1.PasswordOAuthFlow`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordOAuthFlow {
    /// Token endpoint URL.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub token_url: String,
    /// Optional refresh token endpoint URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_url: Option<String>,
    /// Map of available OAuth scopes to human-readable descriptions (optional; omitted when empty).
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub scopes: BTreeMap<String, String>,
}

/// Configuration for the OAuth 2.0 Device Code flow (RFC 8628, `lf.a2a.v1.DeviceCodeOAuthFlow`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceCodeOAuthFlow {
    /// Device authorization endpoint URL.
    #[serde(deserialize_with = "deserialize_null_default")]
    pub device_authorization_url: String,
    /// Token endpoint URL.
    #[serde(deserialize_with = "deserialize_null_default")]
    pub token_url: String,
    /// Optional refresh token endpoint URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_url: Option<String>,
    /// Map of available OAuth scopes to human-readable descriptions (`REQUIRED`).
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub scopes: BTreeMap<String, String>,
}

/// Authentication details for push notifications (`lf.a2a.v1.AuthenticationInfo`).
///
/// Credentials are stored in [`SecretString`] (zeroized on drop) and always redacted in `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticationInfo {
    /// HTTP authentication scheme from the IANA registry (e.g. `"Bearer"`, `"Basic"`).
    #[serde(deserialize_with = "deserialize_null_default")]
    pub scheme: String,
    /// Optional credentials payload (e.g. bearer token).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<SecretString>,
}

impl fmt::Debug for AuthenticationInfo {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthenticationInfo")
            .field("scheme", &self.scheme)
            .field(
                "credentials",
                &self.credentials.as_ref().map(|_secret| "<REDACTED>"),
            )
            .finish()
    }
}
