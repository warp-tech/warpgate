use std::collections::HashMap;
use std::fmt::{Display, Formatter};
use std::sync::LazyLock;
use std::time::SystemTime;

use data_encoding::BASE64;
use openidconnect::{AuthType, ClientId, ClientSecret, IssuerUrl};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::SsoError;

/// A role mapping value that accepts either a single role or a list of roles.
/// In YAML config: `"group": "role"` or `"group": ["role1", "role2"]`
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum RoleMapping {
    Single(String),
    Multiple(Vec<String>),
}

impl RoleMapping {
    pub fn roles(&self) -> Vec<String> {
        match self {
            Self::Single(s) => vec![s.clone()],
            Self::Multiple(v) => v.clone(),
        }
    }
}

#[allow(clippy::unwrap_used)]
pub static GOOGLE_ISSUER_URL: LazyLock<IssuerUrl> =
    LazyLock::new(|| IssuerUrl::new("https://accounts.google.com".to_string()).unwrap());

#[allow(clippy::unwrap_used)]
pub static APPLE_ISSUER_URL: LazyLock<IssuerUrl> =
    LazyLock::new(|| IssuerUrl::new("https://appleid.apple.com".to_string()).unwrap());

#[derive(Clone, Default, Debug, Serialize, Deserialize, JsonSchema)]
pub enum SsoProviderReturnUrlPrefix {
    #[serde(rename = "@")]
    #[default]
    AtSign,
    #[serde(rename = "_")]
    Underscore,
}

impl Display for SsoProviderReturnUrlPrefix {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AtSign => write!(f, "@"),
            Self::Underscore => write!(f, "_"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, JsonSchema)]
pub enum SsoReturnUrlDomainPreference {
    #[default]
    #[serde(rename = "external_host")]
    ExternalHost,
    #[serde(rename = "host_header")]
    HostHeader,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SsoProviderKubernetesConfig {
    /// Public OIDC client id used by kubectl (kubelogin). Must be listed in the
    /// provider's `additional_trusted_audiences`.
    pub client_id: String,
    /// Extra scopes for kubelogin. Defaults to openid/email/profile when unset.
    pub scopes: Option<Vec<String>>,
    /// Optional client secret (only for confidential kubectl clients).
    pub client_secret: Option<String>,
}

impl SsoProviderKubernetesConfig {
    /// kubelogin scopes, falling back to the OIDC defaults when unset.
    pub fn scopes_or_default(&self) -> Vec<String> {
        self.scopes
            .clone()
            .unwrap_or_else(|| ["openid", "email", "profile"].map(String::from).to_vec())
    }
}

/// Which claim identifies a Warpgate user at this provider
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SsoMatchBy {
    /// Match the `email` claim against the SSO credential's e-mail
    #[default]
    Email,
    /// Match the `sub` claim against the subject of an SSO credential for this
    /// provider. The `email` claim is not required
    Subject,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct SsoProviderConfig {
    pub name: String,
    pub label: Option<String>,
    pub provider: SsoInternalProviderConfig,
    pub return_domain_whitelist: Option<Vec<String>>,
    #[serde(default)]
    pub return_url_domain: SsoReturnUrlDomainPreference,
    #[serde(default)]
    pub return_url_prefix: SsoProviderReturnUrlPrefix,
    #[serde(default)]
    pub auto_create_users: bool,
    #[serde(default)]
    pub match_by: SsoMatchBy,
    /// Default credential policy for auto-created users.
    /// Keys: "http", "ssh", "mysql", "postgres"
    /// Values: list of credential kinds e.g. ["sso"], ["web"], []
    pub default_credential_policy: Option<serde_json::Value>,
    /// kubectl OIDC parameters for generating a kubelogin kubeconfig.
    #[serde(default)]
    pub kubernetes: Option<SsoProviderKubernetesConfig>,
    /// Disables "log out from Warpgate" functionality when the provider supports single logout
    #[serde(default)]
    pub disable_local_logout: bool,
}

impl SsoProviderConfig {
    pub fn label(&self) -> &str {
        self.label
            .as_deref()
            .unwrap_or_else(|| self.provider.label())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type")]
#[allow(clippy::large_enum_variant)]
pub enum SsoInternalProviderConfig {
    #[serde(rename = "google")]
    Google {
        #[schemars(with = "String")]
        client_id: ClientId,
        #[schemars(with = "String")]
        client_secret: ClientSecret,
        /// Service account email for Google Directory API group lookups
        service_account_email: Option<String>,
        /// PEM private key from the service account JSON key file
        service_account_key: Option<String>,
        /// A Google Workspace admin email for domain-wide delegation
        admin_email: Option<String>,
        /// Maps Google group email addresses to Warpgate role names.
        /// Use "*" as a key to set a default role for any group not explicitly mapped.
        role_mappings: Option<HashMap<String, RoleMapping>>,
        admin_role_mappings: Option<HashMap<String, RoleMapping>>,
    },
    #[serde(rename = "apple")]
    Apple {
        #[schemars(with = "String")]
        client_id: ClientId,
        #[schemars(with = "String")]
        client_secret: ClientSecret,
        key_id: String,
        team_id: String,
    },
    #[serde(rename = "azure")]
    Azure {
        #[schemars(with = "String")]
        client_id: ClientId,
        #[schemars(with = "String")]
        client_secret: ClientSecret,
        tenant: String,
    },
    #[serde(rename = "custom")]
    Custom {
        #[schemars(with = "String")]
        client_id: ClientId,
        #[schemars(with = "String")]
        client_secret: ClientSecret,
        #[schemars(with = "String")]
        issuer_url: IssuerUrl,
        /// Full discovery document URL when it is hosted separately from the issuer.
        /// The document and ID tokens must still match issuer_url exactly.
        /// Kubernetes OIDC clients discover from issuer_url and ignore this
        #[schemars(with = "Option<String>")]
        discovery_url: Option<openidconnect::url::Url>,
        scopes: Vec<String>,
        /// Maps the groups in the roles claim to Warpgate role names. The
        /// mapped roles follow the claim: a login without it removes them.
        role_mappings: Option<HashMap<String, RoleMapping>>,
        /// Like role_mappings, for admin roles and the admin roles claim.
        admin_role_mappings: Option<HashMap<String, RoleMapping>>,
        /// OIDC claim to read group memberships from (e.g. "groups").
        /// Its values are mapped to roles via role_mappings / admin_role_mappings.
        /// When unset, the warpgate_roles / warpgate_admin_roles claims are used.
        roles_claim: Option<String>,
        admin_roles_claim: Option<String>,
        additional_trusted_audiences: Option<Vec<String>>,
        #[serde(default)]
        trust_unknown_audiences: bool,
        /// Fail closed when the roles claim is missing: sync an empty role set
        /// instead of leaving the stored memberships in place. Set it only when
        /// the provider emits the claim for every user; otherwise a login that
        /// could not read the claim would take every role away.
        #[serde(default)]
        require_roles_claim: bool,
    },
}

#[derive(Debug, Serialize)]
struct AppleIDClaims<'a> {
    sub: &'a str,
    aud: &'a str,
    exp: usize,
    nbf: usize,
    iss: &'a str,
}

impl SsoInternalProviderConfig {
    #[inline]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Google { .. } => "Google",
            Self::Apple { .. } => "Apple",
            Self::Azure { .. } => "Azure",
            Self::Custom { .. } => "SSO",
        }
    }

    #[inline]
    pub const fn client_id(&self) -> &ClientId {
        match self {
            Self::Google { client_id, .. }
            | Self::Apple { client_id, .. }
            | Self::Azure { client_id, .. }
            | Self::Custom { client_id, .. } => client_id,
        }
    }

    #[inline]
    pub fn client_secret(&self) -> Result<ClientSecret, SsoError> {
        Ok(match self {
            Self::Google { client_secret, .. }
            | Self::Azure { client_secret, .. }
            | Self::Custom { client_secret, .. } => client_secret.clone(),
            Self::Apple {
                client_secret,
                client_id,
                key_id,
                team_id,
            } => {
                let key_content =
                    BASE64
                        .decode(client_secret.secret().as_bytes())
                        .map_err(|e| {
                            SsoError::ConfigError(format!(
                                "could not decode base64 client_secret: {e}"
                            ))
                        })?;
                let key = jsonwebtoken::EncodingKey::from_ec_pem(&key_content).map_err(|e| {
                    SsoError::ConfigError(format!(
                        "could not parse client_secret as a private key: {e}"
                    ))
                })?;
                let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
                header.kid = Some(key_id.into());

                #[allow(clippy::unwrap_used)]
                ClientSecret::new(jsonwebtoken::encode(
                    &header,
                    &AppleIDClaims {
                        aud: &APPLE_ISSUER_URL,
                        sub: client_id,
                        exp: SystemTime::now()
                            .duration_since(SystemTime::UNIX_EPOCH)
                            .unwrap()
                            .as_secs() as usize
                            + 600,
                        nbf: SystemTime::now()
                            .duration_since(SystemTime::UNIX_EPOCH)
                            .unwrap()
                            .as_secs() as usize,
                        iss: team_id,
                    },
                    &key,
                )?)
            }
        })
    }

    pub const fn discovery_url(&self) -> Option<&openidconnect::url::Url> {
        match self {
            Self::Custom { discovery_url, .. } => discovery_url.as_ref(),
            _ => None,
        }
    }

    #[inline]
    pub fn issuer_url(&self) -> Result<IssuerUrl, SsoError> {
        Ok(match self {
            Self::Google { .. } => GOOGLE_ISSUER_URL.clone(),
            Self::Apple { .. } => APPLE_ISSUER_URL.clone(),
            Self::Azure { tenant, .. } => {
                IssuerUrl::new(format!("https://login.microsoftonline.com/{tenant}/v2.0"))?
            }
            Self::Custom { issuer_url, .. } => {
                let mut url = issuer_url.url().clone();
                let path = url.path().to_owned();
                if let Some(path) = path.strip_suffix("/.well-known/openid-configuration") {
                    url.set_path(path);
                    let url_string = url.to_string();
                    IssuerUrl::new(url_string.trim_end_matches('/').into())?
                } else {
                    issuer_url.clone()
                }
            }
        })
    }

    #[inline]
    pub fn scopes(&self) -> Vec<String> {
        match self {
            Self::Google { .. } | Self::Azure { .. } => {
                vec!["email".into(), "profile".into()]
            }
            Self::Custom { scopes, .. } => scopes.clone(),
            Self::Apple { .. } => vec![],
        }
    }

    #[inline]
    pub fn extra_parameters(&self) -> HashMap<String, String> {
        match self {
            Self::Apple { .. } => {
                let mut map = HashMap::new();
                map.insert("response_mode".to_string(), "form_post".to_string());
                map
            }
            _ => HashMap::new(),
        }
    }

    #[inline]
    pub const fn auth_type(&self) -> AuthType {
        #[allow(clippy::match_like_matches_macro)]
        match self {
            Self::Apple { .. } => AuthType::RequestBody,
            _ => AuthType::BasicAuth,
        }
    }

    #[inline]
    pub const fn needs_pkce_verifier(&self) -> bool {
        #[allow(clippy::match_like_matches_macro)]
        match self {
            Self::Apple { .. } => false,
            _ => true,
        }
    }

    pub const fn supports_role_claims(&self) -> bool {
        !matches!(self, Self::Google { .. })
    }

    #[inline]
    pub fn role_mappings(&self) -> Option<HashMap<String, RoleMapping>> {
        #[allow(clippy::match_like_matches_macro)]
        match self {
            Self::Google { role_mappings, .. } | Self::Custom { role_mappings, .. } => {
                role_mappings.clone()
            }
            _ => None,
        }
    }

    #[inline]
    pub fn admin_role_mappings(&self) -> Option<HashMap<String, RoleMapping>> {
        #[allow(clippy::match_like_matches_macro)]
        match self {
            Self::Google {
                admin_role_mappings,
                ..
            }
            | Self::Custom {
                admin_role_mappings,
                ..
            } => admin_role_mappings.clone(),
            _ => None,
        }
    }

    #[inline]
    pub fn roles_claim(&self) -> &str {
        match self {
            Self::Custom { roles_claim, .. } => roles_claim.as_deref(),
            _ => None,
        }
        .unwrap_or("warpgate_roles")
    }

    #[inline]
    pub fn require_roles_claim(&self) -> bool {
        match self {
            Self::Custom {
                require_roles_claim,
                ..
            } => *require_roles_claim,
            _ => false,
        }
    }

    #[inline]
    pub fn admin_roles_claim(&self) -> &str {
        match self {
            Self::Custom {
                admin_roles_claim, ..
            } => admin_roles_claim.as_deref(),
            _ => None,
        }
        .unwrap_or("warpgate_admin_roles")
    }

    #[inline]
    pub const fn additional_trusted_audiences(&self) -> Option<&Vec<String>> {
        #[allow(clippy::match_like_matches_macro)]
        match self {
            Self::Custom {
                additional_trusted_audiences,
                ..
            } => additional_trusted_audiences.as_ref(),
            _ => None,
        }
    }

    #[inline]
    pub const fn trust_unknown_audiences(&self) -> bool {
        #[allow(clippy::match_like_matches_macro)]
        match self {
            Self::Custom {
                trust_unknown_audiences,
                ..
            } => *trust_unknown_audiences,
            _ => false,
        }
    }
}
