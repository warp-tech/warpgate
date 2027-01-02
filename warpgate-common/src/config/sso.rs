use std::collections::HashMap;
use std::fmt::{Display, Formatter};

use poem_openapi::types::{ParseError, ParseFromJSON, ParseResult};
use poem_openapi::{Enum, Object, Union};
use schemars::JsonSchema;
use sea_orm::FromJsonQueryResult;
use serde::{Deserialize, Serialize};
use url::Url;

use super::UserRequireCredentialsPolicy;
use super::defaults::_default_true;
use crate::auth::SsoIdentity;
use crate::{MaybeSecretRef, SecretRef, StoredSecret, StoredSecrets};

/// Roles granted by a group
pub type RoleMappings = HashMap<String, Vec<String>>;

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Enum)]
pub enum SsoProviderReturnUrlPrefix {
    #[serde(rename = "@")]
    #[oai(rename = "@")]
    #[default]
    AtSign,
    #[serde(rename = "_")]
    #[oai(rename = "_")]
    Underscore,
}

impl SsoProviderReturnUrlPrefix {
    /// Path that the identity provider sends the browser back to after a login
    pub fn return_path(self) -> String {
        format!("{self}warpgate/api/sso/return")
    }
}

impl Display for SsoProviderReturnUrlPrefix {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AtSign => write!(f, "@"),
            Self::Underscore => write!(f, "_"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Enum)]
pub enum SsoReturnUrlDomainPreference {
    #[default]
    #[serde(rename = "external_host")]
    #[oai(rename = "external_host")]
    ExternalHost,
    #[serde(rename = "host_header")]
    #[oai(rename = "host_header")]
    HostHeader,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Object)]
pub struct SsoProviderKubernetesConfig {
    /// Public OIDC client id used by kubectl (kubelogin). Must be listed in the
    /// provider's `additional_trusted_audiences`.
    #[oai(validator(min_length = 1, max_length = 255))]
    pub client_id: String,
    /// Extra scopes for kubelogin. Defaults to openid/email/profile when unset.
    #[oai(validator(max_items = 64, max_length = 255))]
    pub scopes: Option<Vec<String>>,
    /// Optional client secret (only for confidential kubectl clients).
    /// Every user receives it in their kubeconfig
    #[oai(validator(max_length = 1024))]
    pub client_secret: Option<String>,
}

impl SsoProviderKubernetesConfig {
    pub fn scopes_or_default(&self) -> Vec<String> {
        self.scopes
            .clone()
            .unwrap_or_else(|| ["openid", "email", "profile"].map(String::from).to_vec())
    }
}

pub const EMAIL_CLAIM: &str = "email";

#[allow(clippy::unnecessary_wraps)] // serde's default signature
fn _default_bootstrap_claim() -> Option<String> {
    Some(EMAIL_CLAIM.into())
}

/// An omitted key is the default. `null` is no claim
fn _parse_bootstrap_claim(value: Option<serde_json::Value>) -> ParseResult<Option<String>> {
    match value {
        None => Ok(_default_bootstrap_claim()),
        value => ParseFromJSON::parse_from_json(value).map_err(ParseError::propagate),
    }
}

#[derive(
    Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Object, FromJsonQueryResult,
)]
pub struct SsoProviderConfig {
    #[oai(validator(min_length = 1, max_length = 255))]
    pub name: String,
    #[serde(default = "_default_true")]
    #[oai(default = "_default_true")]
    pub enabled: bool,
    #[oai(validator(min_length = 1, max_length = 255))]
    pub label: Option<String>,
    pub provider: SsoInternalProviderConfig,
    #[oai(validator(max_items = 64, max_length = 255))]
    pub return_domain_whitelist: Option<Vec<String>>,
    #[serde(default)]
    pub return_url_domain: SsoReturnUrlDomainPreference,
    #[serde(default)]
    pub return_url_prefix: SsoProviderReturnUrlPrefix,
    #[serde(default)]
    #[oai(default)]
    pub auto_create_users: bool,
    /// Claim used to match the user on first login and get their sub claim.
    /// `email` if omitted. `null` is no claim
    #[serde(default = "_default_bootstrap_claim")]
    #[oai(
        nullable,
        deserialize_with = "_parse_bootstrap_claim",
        validator(min_length = 1, max_length = 255)
    )]
    pub bootstrap_claim: Option<String>,
    /// Maps the user's groups to Warpgate role names. A login without a
    /// group removes the roles mapped to it.
    /// For Google the keys are group e-mail addresses, and "*" sets the roles
    /// of any group that is not listed
    #[serde(default)]
    pub role_mappings: Option<RoleMappings>,
    /// Like role_mappings, for admin roles
    #[serde(default)]
    pub admin_role_mappings: Option<RoleMappings>,
    /// Default credential policy for auto-created users.
    pub default_credential_policy: Option<UserRequireCredentialsPolicy>,
    /// kubectl OIDC parameters for generating a kubelogin kubeconfig.
    #[serde(default)]
    pub kubernetes: Option<SsoProviderKubernetesConfig>,
    /// Disable the "log out from Warpgate" link when the provider supports SLO
    #[serde(default)]
    #[oai(default)]
    pub disable_local_logout: bool,
}

impl SsoProviderConfig {
    /// Whether a login that matches no credential gets a new user. Without a
    /// usable value of the bootstrap claim, such as a verified e-mail,
    /// nothing vouches for the name that the user would get
    pub const fn creates_user_for(&self, identity: &SsoIdentity) -> bool {
        self.auto_create_users && (identity.bootstrap.is_some() || self.bootstrap_claim.is_none())
    }

    pub fn label(&self) -> &str {
        self.label
            .as_deref()
            .unwrap_or_else(|| self.provider.label())
    }

    /// Apple sends no groups, and mappings without groups would take every
    /// mapped role away at each login
    pub const fn check_role_mappings(&self) -> Result<(), &'static str> {
        let mapped = self.role_mappings.is_some() || self.admin_role_mappings.is_some();
        if mapped && matches!(self.provider, SsoInternalProviderConfig::Apple(_)) {
            return Err("Apple does not provide groups, role mappings cannot be used");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Object)]
pub struct RoleClaims {
    /// OIDC claim to read group memberships from (e.g. "groups").
    /// When unset, the warpgate_roles / warpgate_admin_roles claims are used.
    #[oai(validator(min_length = 1, max_length = 255))]
    pub roles_claim: Option<String>,
    #[oai(validator(min_length = 1, max_length = 255))]
    pub admin_roles_claim: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Object)]
pub struct GoogleProviderConfig {
    #[oai(validator(min_length = 1, max_length = 255))]
    pub client_id: String,
    pub client_secret: MaybeSecretRef,
    /// Service account email for Google Directory API group lookups
    #[oai(validator(min_length = 1, max_length = 255))]
    pub service_account_email: Option<String>,
    /// PEM private key from the service account JSON key file
    pub service_account_key: Option<MaybeSecretRef>,
    /// A Google Workspace admin email for domain-wide delegation
    #[oai(validator(min_length = 1, max_length = 255))]
    pub admin_email: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Object)]
pub struct AppleProviderConfig {
    #[oai(validator(min_length = 1, max_length = 255))]
    pub client_id: String,
    /// The EC private key that signs the client secret JWT. PEM, optionally
    /// base64-encoded
    pub client_secret: MaybeSecretRef,
    #[oai(validator(min_length = 1, max_length = 255))]
    pub key_id: String,
    #[oai(validator(min_length = 1, max_length = 255))]
    pub team_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Object)]
pub struct AzureProviderConfig {
    #[oai(validator(min_length = 1, max_length = 255))]
    pub client_id: String,
    pub client_secret: MaybeSecretRef,
    /// Tenant ID or domain. It becomes a path segment of the issuer URL
    #[oai(validator(max_length = 255, pattern = "^[A-Za-z0-9.-]+$"))]
    pub tenant: String,
    #[serde(flatten)]
    #[oai(flatten)]
    pub roles: RoleClaims,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Object)]
pub struct CustomProviderConfig {
    #[oai(validator(min_length = 1, max_length = 255))]
    pub client_id: String,
    /// Blank in responses; blank in an update keeps the stored secret
    pub client_secret: MaybeSecretRef,
    #[oai(validator(max_length = 2048, pattern = "^https?://"))]
    pub issuer_url: String,
    /// Full discovery document URL when it is hosted separately from the issuer.
    /// The document and ID tokens must still match issuer_url exactly.
    /// Kubernetes OIDC clients discover from issuer_url and ignore this
    #[oai(validator(max_length = 2048, pattern = "^https?://"))]
    pub discovery_url: Option<String>,
    #[oai(validator(max_items = 64))]
    pub scopes: Vec<String>,
    #[serde(flatten)]
    #[oai(flatten)]
    pub roles: RoleClaims,
    #[oai(validator(max_items = 64))]
    pub additional_trusted_audiences: Option<Vec<String>>,
    #[serde(default)]
    #[oai(default)]
    pub trust_unknown_audiences: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Union)]
#[serde(tag = "type")]
#[oai(rename = "SsoProviderSettings", discriminator_name = "type", one_of)]
pub enum SsoInternalProviderConfig {
    #[serde(rename = "google")]
    #[oai(mapping = "google")]
    Google(GoogleProviderConfig),
    #[serde(rename = "apple")]
    #[oai(mapping = "apple")]
    Apple(AppleProviderConfig),
    #[serde(rename = "azure")]
    #[oai(mapping = "azure")]
    Azure(AzureProviderConfig),
    #[serde(rename = "custom")]
    #[oai(mapping = "custom")]
    Custom(CustomProviderConfig),
}

impl SsoInternalProviderConfig {
    #[inline]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Google(_) => "Google",
            Self::Apple(_) => "Apple",
            Self::Azure(_) => "Azure",
            Self::Custom(_) => "SSO",
        }
    }

    pub fn client_id(&self) -> &str {
        match self {
            Self::Google(c) => &c.client_id,
            Self::Apple(c) => &c.client_id,
            Self::Azure(c) => &c.client_id,
            Self::Custom(c) => &c.client_id,
        }
    }

    pub const fn client_secret(&self) -> &MaybeSecretRef {
        match self {
            Self::Google(c) => &c.client_secret,
            Self::Apple(c) => &c.client_secret,
            Self::Azure(c) => &c.client_secret,
            Self::Custom(c) => &c.client_secret,
        }
    }

    pub const fn client_secret_mut(&mut self) -> &mut MaybeSecretRef {
        match self {
            Self::Google(c) => &mut c.client_secret,
            Self::Apple(c) => &mut c.client_secret,
            Self::Azure(c) => &mut c.client_secret,
            Self::Custom(c) => &mut c.client_secret,
        }
    }

    pub const fn service_account_key(&self) -> Option<&MaybeSecretRef> {
        match self {
            Self::Google(c) => c.service_account_key.as_ref(),
            _ => None,
        }
    }

    pub fn secret_references(&self) -> Vec<SecretRef> {
        [Some(self.client_secret()), self.service_account_key()]
            .into_iter()
            .flatten()
            .filter_map(|secret| secret.as_reference().cloned())
            .collect()
    }

    pub fn discovery_url(&self) -> Result<Option<Url>, url::ParseError> {
        match self {
            Self::Custom(CustomProviderConfig {
                discovery_url: Some(url),
                ..
            }) => Ok(Some(Url::parse(url)?)),
            _ => Ok(None),
        }
    }

    // Tokens and the discovery document must contain exactly this issuer
    pub fn issuer_url(&self) -> Result<String, url::ParseError> {
        Ok(match self {
            Self::Google(_) => "https://accounts.google.com".into(),
            Self::Apple(_) => "https://appleid.apple.com".into(),
            Self::Azure(c) => format!("https://login.microsoftonline.com/{}/v2.0", c.tenant),
            Self::Custom(c) => {
                let mut url = Url::parse(&c.issuer_url)?;
                let path = url.path().to_owned();
                if let Some(path) = path.strip_suffix("/.well-known/openid-configuration") {
                    url.set_path(path);
                    url.to_string().trim_end_matches('/').into()
                } else {
                    c.issuer_url.clone()
                }
            }
        })
    }

    #[inline]
    pub fn scopes(&self) -> Vec<String> {
        match self {
            Self::Google(_) | Self::Azure(_) => {
                vec!["email".into(), "profile".into()]
            }
            Self::Custom(c) => c.scopes.clone(),
            Self::Apple(_) => vec![],
        }
    }

    pub const fn supports_role_claims(&self) -> bool {
        !matches!(self, Self::Google(_))
    }

    const fn role_claims(&self) -> Option<&RoleClaims> {
        match self {
            Self::Azure(c) => Some(&c.roles),
            Self::Custom(c) => Some(&c.roles),
            _ => None,
        }
    }

    #[inline]
    pub fn roles_claim(&self) -> &str {
        self.role_claims()
            .and_then(|c| c.roles_claim.as_deref())
            .unwrap_or("warpgate_roles")
    }

    #[inline]
    pub fn admin_roles_claim(&self) -> &str {
        self.role_claims()
            .and_then(|c| c.admin_roles_claim.as_deref())
            .unwrap_or("warpgate_admin_roles")
    }

    #[inline]
    pub const fn additional_trusted_audiences(&self) -> Option<&Vec<String>> {
        match self {
            Self::Custom(c) => c.additional_trusted_audiences.as_ref(),
            _ => None,
        }
    }

    #[inline]
    pub const fn trust_unknown_audiences(&self) -> bool {
        match self {
            Self::Custom(c) => c.trust_unknown_audiences,
            _ => false,
        }
    }
}

impl StoredSecrets for SsoInternalProviderConfig {
    fn stored_secrets_mut(&mut self) -> Vec<&mut StoredSecret> {
        let (client_secret, service_account_key) = match self {
            Self::Google(c) => (&mut c.client_secret, c.service_account_key.as_mut()),
            Self::Apple(c) => (&mut c.client_secret, None),
            Self::Azure(c) => (&mut c.client_secret, None),
            Self::Custom(c) => (&mut c.client_secret, None),
        };
        client_secret
            .stored_secrets_mut()
            .into_iter()
            .chain(service_account_key.map_or_default(StoredSecrets::stored_secrets_mut))
            .collect()
    }
}

impl StoredSecrets for SsoProviderConfig {
    fn stored_secrets_mut(&mut self) -> Vec<&mut StoredSecret> {
        self.provider.stored_secrets_mut()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn redaction_blanks_both_google_secrets() {
        let config: SsoInternalProviderConfig = serde_json::from_value(json!({
            "type": "google", "client_id": "id", "client_secret": "s3cret",
            "service_account_key": "pem",
        }))
        .unwrap();
        let redacted = serde_json::to_string(&config.redacted()).unwrap();
        assert!(!redacted.contains("s3cret") && !redacted.contains("pem"));
    }

    #[test]
    fn redaction_blanks_a_malformed_reference() {
        let config: SsoInternalProviderConfig = serde_json::from_value(json!({
            "type": "google", "client_id": "id", "client_secret": "secret://not a reference",
        }))
        .unwrap();
        let redacted = serde_json::to_string(&config.redacted()).unwrap();
        assert!(!redacted.contains("not a reference"));
    }

    #[test]
    fn apple_takes_no_role_mappings() {
        let config = |kind: serde_json::Value| -> SsoProviderConfig {
            serde_json::from_value(json!({
                "name": "x", "provider": kind, "role_mappings": {"g": ["dev"]},
            }))
            .unwrap()
        };
        let apple = config(json!({
            "type": "apple", "client_id": "id", "client_secret": "s",
            "key_id": "k", "team_id": "t",
        }));
        assert!(apple.check_role_mappings().is_err());
        let azure = config(json!({
            "type": "azure", "client_id": "id", "client_secret": "s", "tenant": "t",
        }));
        assert!(azure.check_role_mappings().is_ok());
    }

    #[test]
    fn azure_reads_role_claims() {
        let config: SsoInternalProviderConfig = serde_json::from_value(json!({
            "type": "azure", "client_id": "id", "client_secret": "s", "tenant": "t",
            "roles_claim": "groups",
        }))
        .unwrap();
        assert_eq!(config.roles_claim(), "groups");
        assert_eq!(config.admin_roles_claim(), "warpgate_admin_roles");
    }

    #[test]
    fn custom_issuer_drops_the_discovery_suffix_only() {
        let issuer = |url: &str| {
            serde_json::from_value::<SsoInternalProviderConfig>(json!({
                "type": "custom", "client_id": "id", "client_secret": "s",
                "issuer_url": url, "scopes": [],
            }))
            .unwrap()
            .issuer_url()
            .unwrap()
        };
        assert_eq!(issuer("https://idp.example"), "https://idp.example");
        assert_eq!(
            issuer("https://idp.example/realm/.well-known/openid-configuration"),
            "https://idp.example/realm"
        );
    }
}
