use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use async_trait::async_trait;
use poem_openapi::registry::{MetaSchemaRef, Registry};
use poem_openapi::types::{ParseError, ParseFromJSON, ToJSON};
use poem_openapi::{Enum, Object, Union};
use sea_orm::prelude::StringLen;
use sea_orm::{DeriveActiveEnum, EnumIter, FromJsonQueryResult};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tokio::time::error::Elapsed;

use crate::encryption::EncryptionError;
use crate::{AzureCredentials, Secret, StoredSecret, UserFacingReason, WarpgateError};

#[derive(Debug, thiserror::Error)]
pub enum SecretError {
    #[error("invalid secret reference '{0}': expected format secret://backend/path[#field]")]
    InvalidRef(String),
    #[error("secret backend '{backend}' is not configured")]
    BackendNotConfigured { backend: String },
    #[error("secret not found at '{path}'")]
    NotFound { path: String },
    #[error("secret backend name '{0}' is invalid: use letters, digits, '.', '_' or '-'")]
    InvalidBackendName(String),
    #[error("path '{path}' is outside the paths allowed for secret backend '{backend}'")]
    PathNotAllowed { backend: String, path: String },
    #[error("secret backend error: {0}")]
    Backend(String),
    #[error("invalid SSH certificate request: {0}")]
    InvalidSshSigningRequest(String),
    #[error("SSH certificate signing failed (HTTP {status}): {message}")]
    SshSigning { status: u16, message: String },
}

impl UserFacingReason for SecretError {
    fn user_facing_reason(&self) -> String {
        match self {
            Self::InvalidRef(_) | Self::NotFound { .. } => "Invalid secret reference".into(),
            Self::PathNotAllowed { .. } => {
                "The secret backend is not allowed to be used for this path".into()
            }
            Self::InvalidBackendName(_) => "Invalid secret backend name".into(),
            Self::BackendNotConfigured { .. } | Self::Backend(_) => "Secret backend error".into(),
            Self::InvalidSshSigningRequest(_) => "Invalid SSH certificate request".into(),
            Self::SshSigning { status, message } => ssh_signing_reason(*status, message).into(),
        }
    }
}

fn ssh_signing_reason(status: u16, message: &str) -> &'static str {
    match status {
        400 if message.contains("key_id is not allowed") => {
            "The signing role does not permit a key ID; set allow_user_key_ids=true on it"
        }
        404 => "The secret backend has no signing role or mount at that path",
        400 if message.contains("Unknown role") => {
            "The secret backend has no signing role or mount at that path"
        }
        400 => "The signing role refused the request",
        401 | 403 => "The secret backend denied the signing request",
        _ => "SSH certificate signing failed",
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Enum, EnumIter, DeriveActiveEnum,
)]
#[serde(rename_all = "lowercase")]
#[oai(rename_all = "lowercase")]
#[sea_orm(rs_type = "String", db_type = "String(StringLen::N(16))")]
pub enum BackendType {
    #[sea_orm(string_value = "vault")]
    Vault,
    #[sea_orm(string_value = "openbao")]
    OpenBao,
    #[sea_orm(string_value = "azurekeyvault")]
    AzureKeyVault,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct VaultTokenAuth {
    /// Blank in responses; blank in an update, keeps the stored token
    pub token: StoredSecret,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct VaultAppRoleAuth {
    #[oai(validator(min_length = 1, max_length = 255))]
    pub role_id: String,
    /// Blank in responses; blank in an update, keeps the stored secret ID
    pub secret_id: StoredSecret,
    /// Auth mount; `null` uses `approle`
    #[oai(validator(min_length = 1, max_length = 255))]
    pub mount: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct VaultKubernetesAuth {
    #[oai(validator(min_length = 1, max_length = 255))]
    pub role: String,
    /// Auth mount; `null` uses `kubernetes`
    #[oai(validator(min_length = 1, max_length = 255))]
    pub mount: Option<String>,
}

/// Entra ID sign-in for an Azure Key Vault backend
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct AzureKeyVaultAuth {
    pub credentials: AzureCredentials,
}

/// Sign-in settings of a backend. `Azure` is for Azure Key Vault, the others are
/// for Vault / OpenBao
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Union, FromJsonQueryResult)]
#[serde(tag = "method")]
#[oai(discriminator_name = "method", one_of)]
pub enum SecretBackendAuth {
    Token(VaultTokenAuth),
    AppRole(VaultAppRoleAuth),
    Kubernetes(VaultKubernetesAuth),
    Azure(AzureKeyVaultAuth),
}

/// Sign-in settings for Vault / OpenBao
#[derive(Debug, Clone)]
pub enum VaultAuthConfig {
    Token(VaultTokenAuth),
    AppRole(VaultAppRoleAuth),
    Kubernetes(VaultKubernetesAuth),
}

/// A backend type with a sign-in method that applies to it
#[derive(Debug, Clone)]
pub enum SecretBackendConnection {
    Vault(VaultAuthConfig),
    AzureKeyVault(AzureCredentials),
}

impl SecretBackendAuth {
    /// Exposes inner secret for redaction/restore
    pub const fn secret(&self) -> Option<&StoredSecret> {
        match self {
            Self::Token(auth) => Some(&auth.token),
            Self::AppRole(auth) => Some(&auth.secret_id),
            Self::Kubernetes(_) => None,
            Self::Azure(auth) => auth.credentials.stored_secret(),
        }
    }

    pub const fn secret_mut(&mut self) -> Option<&mut StoredSecret> {
        match self {
            Self::Token(auth) => Some(&mut auth.token),
            Self::AppRole(auth) => Some(&mut auth.secret_id),
            Self::Kubernetes(_) => None,
            Self::Azure(auth) => auth.credentials.stored_secret_mut(),
        }
    }

    /// The sign-in method's name in the API
    pub const fn method(&self) -> &'static str {
        match self {
            Self::Token(_) => "Token",
            Self::AppRole(_) => "AppRole",
            Self::Kubernetes(_) => "Kubernetes",
            Self::Azure(_) => "Azure",
        }
    }

    /// `None` if this sign-in method does not apply to the backend type
    pub fn connection(&self, backend_type: BackendType) -> Option<SecretBackendConnection> {
        let vault = match (backend_type, self.clone()) {
            (BackendType::AzureKeyVault, Self::Azure(auth)) => {
                return Some(SecretBackendConnection::AzureKeyVault(auth.credentials));
            }
            (BackendType::AzureKeyVault, _) | (_, Self::Azure(_)) => return None,
            (BackendType::Vault | BackendType::OpenBao, Self::Token(auth)) => {
                VaultAuthConfig::Token(auth)
            }
            (BackendType::Vault | BackendType::OpenBao, Self::AppRole(auth)) => {
                VaultAuthConfig::AppRole(auth)
            }
            (BackendType::Vault | BackendType::OpenBao, Self::Kubernetes(auth)) => {
                VaultAuthConfig::Kubernetes(auth)
            }
        };
        Some(SecretBackendConnection::Vault(vault))
    }
}

impl StoredSecrets for SecretBackendAuth {
    fn stored_secrets_mut(&mut self) -> Vec<&mut StoredSecret> {
        self.secret_mut().into_iter().collect()
    }
}

#[derive(Debug, Clone)]
pub struct SecretBackendConfig {
    pub name: String,
    pub address: String,
    pub namespace: Option<String>,
    pub connection: SecretBackendConnection,
    pub tls_skip_verify: bool,
    /// Path prefixes the backend may be used for, empty = any: `mount/path`
    /// for a KV read, `mount/sign/role` for SSH certificate signing, the exact
    /// secret or key name for Azure Key Vault
    pub allowed_paths: Vec<String>,
    /// Tags that also allow an item, empty = none: `key=value`, or `key` for any
    /// value
    pub allowed_tags: Vec<String>,
}

/// Prefixes match whole path segments: `secret/app` covers `secret/app/db`
/// but not `secret/apple`.
pub fn path_allowed(allowed: &[String], path: &str) -> bool {
    allowed.is_empty()
        || allowed.iter().any(|prefix| {
            let prefix = prefix.trim_end_matches('/');
            path == prefix
                || path
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
}

/// Result of checking an item's name against the filters
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameAccess {
    Allowed,
    Denied,
    /// Depends on the item's tags, see [`tags_allowed`]
    NeedsTags,
}

/// An item is allowed if there are no filters, if its name matches a path prefix,
/// or if it has an allowed tag
pub fn access_for_name(
    allowed_paths: &[String],
    allowed_tags: &[String],
    name: &str,
) -> NameAccess {
    let by_name = !allowed_paths.is_empty() && path_allowed(allowed_paths, name);
    if (allowed_paths.is_empty() && allowed_tags.is_empty()) || by_name {
        NameAccess::Allowed
    } else if allowed_tags.is_empty() {
        NameAccess::Denied
    } else {
        NameAccess::NeedsTags
    }
}

/// `key=value` matches the exact tag, `key` matches any value
pub fn tags_allowed(allowed_tags: &[String], tags: &HashMap<String, String>) -> bool {
    allowed_tags
        .iter()
        .any(|entry| match entry.split_once('=') {
            Some((key, value)) => tags.get(key).is_some_and(|v| v == value),
            None => tags.contains_key(entry.as_str()),
        })
}

/// Whether the filters allow an item with these tags
pub fn item_allowed(
    allowed_paths: &[String],
    allowed_tags: &[String],
    name: &str,
    tags: &HashMap<String, String>,
) -> bool {
    match access_for_name(allowed_paths, allowed_tags, name) {
        NameAccess::Allowed => true,
        NameAccess::Denied => false,
        NameAccess::NeedsTags => tags_allowed(allowed_tags, tags),
    }
}

/// Accepts `key=value` or `key`
pub fn validate_tag_filter(entry: &str) -> Result<(), String> {
    let key = entry.split_once('=').map_or(entry, |(key, _)| key);
    if key.is_empty() || key != key.trim() || entry.chars().any(char::is_control) {
        return Err(format!(
            "'{entry}' is not a tag filter: use key=value, or key for any value"
        ));
    }
    Ok(())
}

pub const REFERENCE_SCHEME: &str = "secret://";

/// A reference to a secret in a configured backend: `secret://backend/path[#field]`.
///
/// - Vault / OpenBao: the path is `mount/path` of a KV v2 entry, and the field is
///   required
/// - Azure Key Vault: the path is `name[/version]`, and the field is a key of a JSON
///   value
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SecretRef {
    pub backend: String,
    /// One or more `/`-separated segments
    pub path: String,
    pub field: Option<String>,
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{REFERENCE_SCHEME}{}/{}", self.backend, self.path)?;
        if let Some(field) = &self.field {
            write!(f, "#{field}")?;
        }
        Ok(())
    }
}

fn is_valid_kv_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg
            .chars()
            .any(|c| c.is_control() || matches!(c, '\\' | '?' | '%' | '#'))
}

impl FromStr for SecretRef {
    type Err = SecretError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let invalid = || SecretError::InvalidRef(s.to_string());
        let rest = s.strip_prefix(REFERENCE_SCHEME).ok_or_else(invalid)?;
        let (backend, rest) = rest.split_once('/').ok_or_else(invalid)?;
        validate_backend_name(backend)?;

        let (path, field) = match rest.split_once('#') {
            Some((_, "")) => return Err(invalid()),
            Some((path, field)) => (path, Some(field.to_string())),
            None => (rest, None),
        };
        if !path.split('/').all(is_valid_kv_segment) {
            return Err(invalid());
        }

        Ok(Self {
            backend: backend.to_string(),
            path: path.to_string(),
            field,
        })
    }
}

/// Result of a reachability check
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    Healthy,
    /// The server accepts the credentials, but does not let them list its
    /// contents. References may still resolve if access is granted per item
    NotAuthorised,
}

/// The kinds of items in a backend
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Enum)]
#[oai(rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    /// A Key Vault secret, or a KV v2 entry (`mount/path`)
    Secret,
    /// A Key Vault key that can sign
    Key,
    /// A Vault SSH signing role (`mount/sign/role`)
    SshRole,
}

/// A listed item of a backend, without its value
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Object)]
pub struct BackendItem {
    pub name: String,
    pub kind: ItemKind,
    /// Also empty if the backend did not have to read the tags
    pub tags: HashMap<String, String>,
    /// Not disabled, not expired and already valid
    pub enabled: bool,
    /// The backend's filters allow it
    pub allowed: bool,
}

/// The most items of one kind a listing returns
pub const MAX_LISTED: usize = 500;

/// Time limit for a whole listing, across all its requests
pub const LIST_DEADLINE: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListScope {
    /// Every item, including those that the filters refuse
    All,
    /// Only enabled items that the filters allow
    Usable,
}

#[derive(Debug, Clone)]
pub struct Listing {
    scope: ListScope,
    pub items: Vec<BackendItem>,
    /// More items exist than are listed
    pub truncated: bool,
    /// Parts of the backend that Warpgate's credentials may not list
    pub skipped: Vec<String>,
}

impl Listing {
    pub const fn new(scope: ListScope) -> Self {
        Self {
            scope,
            items: vec![],
            truncated: false,
            skipped: vec![],
        }
    }

    /// Adds an item if it is in scope. Returns `false` once [`MAX_LISTED`] items of
    /// its kind have been added
    pub fn push(&mut self, item: BackendItem) -> bool {
        if self.scope == ListScope::Usable && !(item.allowed && item.enabled) {
            return true;
        }
        if self.items.iter().filter(|i| i.kind == item.kind).count() >= MAX_LISTED {
            self.truncated = true;
            return false;
        }
        self.items.push(item);
        true
    }

    /// Ends a listing that ran under [`LIST_DEADLINE`]. After a timeout, the items
    /// found so far are kept
    pub fn finish(
        mut self,
        outcome: Result<Result<(), SecretError>, Elapsed>,
    ) -> Result<Self, SecretError> {
        match outcome {
            Ok(result) => result?,
            Err(_) if self.items.is_empty() => {
                return Err(SecretError::Backend(
                    "the backend did not finish listing in time".into(),
                ));
            }
            Err(_) => self.truncated = true,
        }
        self.items
            .sort_by(|a, b| (&a.name, a.kind as u8).cmp(&(&b.name, b.kind as u8)));
        Ok(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Object)]
pub struct ItemVersion {
    pub version: String,
    pub enabled: bool,
}

/// Versions and fields that a reference to an item can use
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Object)]
pub struct ItemDetails {
    /// Newest first. Azure Key Vault only
    pub versions: Vec<ItemVersion>,
    /// Top-level keys of a JSON secret. Empty unless they were requested
    pub fields: Vec<String>,
}

/// The target's sshd logs the certificate key ID verbatim; this keeps a long
/// username from flooding that log.
const MAX_SSH_KEY_ID: usize = 256;

/// A request to sign an SSH user certificate
#[derive(Debug, Clone, Copy)]
pub struct SshCertificateRequest<'a> {
    public_key: &'a str,
    principal: &'a str,
    key_id: &'a str,
}

impl<'a> SshCertificateRequest<'a> {
    /// `public_key` is in OpenSSH format
    pub fn new(
        public_key: &'a str,
        principal: &'a str,
        key_id: &'a str,
    ) -> Result<Self, SecretError> {
        // Vault reads `valid_principals` as a comma-separated list, so a comma
        // would widen the certificate to accounts nobody named.
        if principal.is_empty()
            || principal.contains(',')
            || principal.chars().any(char::is_control)
        {
            return Err(SecretError::InvalidSshSigningRequest(format!(
                "principal {principal:?}"
            )));
        }
        if key_id.len() > MAX_SSH_KEY_ID || key_id.chars().any(char::is_control) {
            return Err(SecretError::InvalidSshSigningRequest(format!(
                "key ID {key_id:?}"
            )));
        }
        Ok(Self {
            public_key,
            principal,
            key_id,
        })
    }

    pub const fn public_key(&self) -> &'a str {
        self.public_key
    }

    pub const fn principal(&self) -> &'a str {
        self.principal
    }

    pub const fn key_id(&self) -> &'a str {
        self.key_id
    }
}

/// Strings are returned unquoted, other values as JSON
pub fn field_value(value: &serde_json::Value) -> Secret<String> {
    Secret::new(match value {
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    })
}

#[async_trait]
pub trait SecretResolver: Send + Sync {
    async fn resolve(&self, reference: &SecretRef) -> Result<Secret<String>, SecretError>;
}

/// A backend name is a path segment of a reference, so it must be unambiguous
/// against the `/` and `#` separators.
pub fn validate_backend_name(name: &str) -> Result<(), SecretError> {
    if !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        Ok(())
    } else {
        Err(SecretError::InvalidBackendName(name.to_string()))
    }
}

/// A stored credential, either a plaintext value (encrypted at rest) or a secret reference (plain)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaybeSecretRef {
    Inline(StoredSecret),
    Reference(SecretRef),
    /// A stored string that starts with the reference scheme but does not
    /// parse. Kept verbatim so it stays visible and correctable; resolving
    /// it fails. A [`StoredSecrets`] walk still redacts and encrypts it.
    Malformed(String),
}

impl MaybeSecretRef {
    pub const fn as_reference(&self) -> Option<&SecretRef> {
        match self {
            Self::Reference(r) => Some(r),
            Self::Inline(_) | Self::Malformed(_) => None,
        }
    }

    pub const fn is_inline(&self) -> bool {
        matches!(self, Self::Inline(_))
    }

    pub fn is_blank(&self) -> bool {
        self.as_inline().is_some_and(StoredSecret::is_blank)
    }

    pub const fn as_inline(&self) -> Option<&StoredSecret> {
        match self {
            Self::Inline(v) => Some(v),
            Self::Reference(_) | Self::Malformed(_) => None,
        }
    }

    pub const fn inline_mut(&mut self) -> Option<&mut StoredSecret> {
        match self {
            Self::Inline(v) => Some(v),
            Self::Reference(_) | Self::Malformed(_) => None,
        }
    }

    /// The credential itself: the inline value decrypted, or the referenced secret fetched
    pub async fn resolve(
        &self,
        backend: &dyn SecretResolver,
    ) -> Result<Secret<String>, WarpgateError> {
        match self {
            Self::Inline(v) => Ok(v.reveal()?),
            Self::Reference(r) => Ok(backend.resolve(r).await?),
            Self::Malformed(raw) => Err(SecretError::InvalidRef(raw.clone()).into()),
        }
    }

    /// Decrypts an inline value in place
    pub fn reveal_inline(&mut self) -> Result<(), EncryptionError> {
        if let Self::Inline(secret) = self {
            *secret = StoredSecret::new(secret.reveal()?);
        }
        Ok(())
    }

    /// An already stored value. Unlike [`Self::from_str`], a malformed
    /// reference is kept as [MaybeSecretRef::Malformed]
    pub fn from_stored(s: String) -> Self {
        Self::from_str(&s).unwrap_or(Self::Malformed(s))
    }

    fn as_string(&self) -> String {
        match self {
            Self::Inline(v) => v.stored_value().to_owned(),
            Self::Reference(r) => r.to_string(),
            Self::Malformed(raw) => raw.clone(),
        }
    }
}

impl Default for MaybeSecretRef {
    fn default() -> Self {
        Self::Inline(StoredSecret::default())
    }
}

/// Walks through every secret value stored inside of a struct
pub trait StoredSecrets {
    fn stored_secrets_mut(&mut self) -> Vec<&mut StoredSecret>;

    fn encrypt_all(&mut self) -> Result<(), EncryptionError> {
        self.stored_secrets_mut()
            .into_iter()
            .try_for_each(StoredSecret::encrypt)
    }

    fn reencrypt_all(&mut self) -> Result<bool, EncryptionError> {
        let mut changed = false;
        for secret in self.stored_secrets_mut() {
            changed |= secret.maybe_reencrypt()?;
        }
        Ok(changed)
    }

    fn all_decryptable(&mut self) -> bool {
        self.stored_secrets_mut()
            .iter()
            .all(|secret| secret.reveal().is_ok())
    }

    fn redact(&mut self) {
        for secret in self.stored_secrets_mut() {
            *secret = StoredSecret::default();
        }
    }

    #[must_use]
    fn redacted(&self) -> Self
    where
        Self: Clone + Sized,
    {
        let mut redacted = self.clone();
        redacted.redact();
        redacted
    }
}

impl StoredSecrets for StoredSecret {
    fn stored_secrets_mut(&mut self) -> Vec<&mut StoredSecret> {
        vec![self]
    }
}

impl StoredSecrets for MaybeSecretRef {
    fn stored_secrets_mut(&mut self) -> Vec<&mut StoredSecret> {
        // Only looks like a reference; it may be a legacy plaintext secret
        if let Self::Malformed(raw) = self {
            *self = Self::Inline(std::mem::take(raw).into());
        }
        self.inline_mut().into_iter().collect()
    }
}

impl FromStr for MaybeSecretRef {
    type Err = SecretError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.starts_with(REFERENCE_SCHEME) {
            SecretRef::from_str(s).map(Self::Reference)
        } else {
            Ok(Self::Inline(StoredSecret::from(s.to_string())))
        }
    }
}

impl From<SecretRef> for MaybeSecretRef {
    fn from(r: SecretRef) -> Self {
        Self::Reference(r)
    }
}

/// Lenient like [from_stored].
/// API input goes through the strict [`ParseFromJSON`] instead.
impl<'de> Deserialize<'de> for MaybeSecretRef {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Self::from_stored(String::deserialize(d)?))
    }
}

impl Serialize for MaybeSecretRef {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.as_string().serialize(s)
    }
}

impl schemars::JsonSchema for MaybeSecretRef {
    fn schema_name() -> Cow<'static, str> {
        "MaybeSecretRef".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "description": "A literal value, or a reference to one: secret://backend/path[#field]",
        })
    }
}

/// Stores a type in a text column, converting with `$to` on the way in and
/// `$from` on the way out.
macro_rules! text_column {
    ($t:ty, $to:expr, $from:expr) => {
        impl From<$t> for sea_orm::Value {
            fn from(v: $t) -> Self {
                ($to)(&v).into()
            }
        }

        impl sea_orm::TryGetable for $t {
            fn try_get_by<I: sea_orm::ColIdx>(
                res: &sea_orm::QueryResult,
                index: I,
            ) -> Result<Self, sea_orm::TryGetError> {
                let s = String::try_get_by(res, index)?;
                ($from)(s).map_err(|e: SecretError| {
                    sea_orm::TryGetError::DbErr(sea_orm::DbErr::Type(e.to_string()))
                })
            }
        }

        impl sea_orm::sea_query::ValueType for $t {
            fn try_from(v: sea_orm::Value) -> Result<Self, sea_orm::sea_query::ValueTypeErr> {
                let s = <String as sea_orm::sea_query::ValueType>::try_from(v)?;
                ($from)(s).map_err(|_: SecretError| sea_orm::sea_query::ValueTypeErr)
            }

            fn type_name() -> String {
                stringify!($t).to_owned()
            }

            fn array_type() -> sea_orm::sea_query::ArrayType {
                sea_orm::sea_query::ArrayType::String
            }

            fn column_type() -> sea_orm::sea_query::ColumnType {
                sea_orm::sea_query::ColumnType::Text
            }
        }

        impl sea_orm::sea_query::Nullable for $t {
            fn null() -> sea_orm::Value {
                <String as sea_orm::sea_query::Nullable>::null()
            }
        }
    };
}

text_column!(MaybeSecretRef, MaybeSecretRef::as_string, |s: String| Ok(
    MaybeSecretRef::from_stored(s)
));
text_column!(SecretRef, SecretRef::to_string, |s: String| s
    .parse::<SecretRef>());
text_column!(
    StoredSecret,
    |s: &StoredSecret| s.stored_value().to_owned(),
    |s: String| Ok(StoredSecret::from(s))
);

impl poem_openapi::types::Type for MaybeSecretRef {
    const IS_REQUIRED: bool = true;
    type RawValueType = String;
    type RawElementValueType = String;

    fn name() -> Cow<'static, str> {
        String::name()
    }

    fn schema_ref() -> MetaSchemaRef {
        String::schema_ref()
    }

    fn register(registry: &mut Registry) {
        String::register(registry);
    }

    fn as_raw_value(&self) -> Option<&Self::RawValueType> {
        match self {
            Self::Inline(v) => v.as_raw_value(),
            Self::Reference(_) | Self::Malformed(_) => None,
        }
    }

    fn raw_element_iter<'a>(
        &'a self,
    ) -> Box<dyn Iterator<Item = &'a Self::RawElementValueType> + 'a> {
        Box::new(self.as_raw_value().into_iter())
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::Inline(v) => poem_openapi::types::Type::is_empty(v),
            Self::Reference(_) | Self::Malformed(_) => false,
        }
    }

    fn is_none(&self) -> bool {
        false
    }
}

impl ParseFromJSON for MaybeSecretRef {
    fn parse_from_json(value: Option<serde_json::Value>) -> poem_openapi::types::ParseResult<Self> {
        let s = String::parse_from_json(value).map_err(|e| ParseError::custom(e.into_message()))?;
        Self::from_str(&s).map_err(|e| ParseError::custom(e.to_string()))
    }
}

impl ToJSON for MaybeSecretRef {
    fn to_json(&self) -> Option<serde_json::Value> {
        Some(serde_json::Value::String(self.as_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REFERENCE: &str = "secret://vault-prod/secret/db#password";

    #[test]
    fn parses_backend_path_and_field() {
        let r: SecretRef = "secret://vault-prod/kv/prod/myapp#password"
            .parse()
            .unwrap();
        assert_eq!(r.backend, "vault-prod");
        assert_eq!(r.path, "kv/prod/myapp");
        assert_eq!(r.field.as_deref(), Some("password"));
    }

    #[test]
    fn field_is_optional() {
        let r: SecretRef = "secret://kv-prod/db-password".parse().unwrap();
        assert_eq!(r.path, "db-password");
        assert_eq!(r.field, None);
        let r: SecretRef = "secret://kv-prod/db-password/0123abcd".parse().unwrap();
        assert_eq!(r.path, "db-password/0123abcd");
    }

    #[test]
    fn allowed_paths_match_whole_segments() {
        let allowed = vec!["secret/app".to_string(), "kv/team/".to_string()];
        assert!(path_allowed(&allowed, "secret/app"));
        assert!(path_allowed(&allowed, "secret/app/db"));
        assert!(path_allowed(&allowed, "kv/team/x"));
        assert!(!path_allowed(&allowed, "secret/apple"));
        assert!(!path_allowed(&allowed, "secret/app-admin/db"));
        assert!(!path_allowed(&allowed, "kv/teams/x"));
        assert!(path_allowed(&[], "anything/at/all"));
    }

    fn tags(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn a_name_or_a_tag_admits_an_item() {
        let paths = vec!["app".to_string()];
        let filter = vec!["warpgate=true".to_string(), "shared".to_string()];
        assert_eq!(access_for_name(&[], &[], "x"), NameAccess::Allowed);
        assert_eq!(access_for_name(&paths, &[], "app-db"), NameAccess::Denied);
        assert_eq!(access_for_name(&paths, &[], "app/v1"), NameAccess::Allowed);
        assert_eq!(access_for_name(&paths, &filter, "app"), NameAccess::Allowed);
        assert_eq!(
            access_for_name(&paths, &filter, "other"),
            NameAccess::NeedsTags
        );
        // With tag filters, an empty path list does not allow every name
        assert_eq!(access_for_name(&[], &filter, "x"), NameAccess::NeedsTags);

        assert!(tags_allowed(&filter, &tags(&[("warpgate", "true")])));
        assert!(!tags_allowed(&filter, &tags(&[("warpgate", "false")])));
        assert!(tags_allowed(&filter, &tags(&[("shared", "")])));
        assert!(tags_allowed(&filter, &tags(&[("shared", "anything")])));
        assert!(!tags_allowed(&filter, &tags(&[("Shared", "x")])));
        assert!(!tags_allowed(&filter, &HashMap::new()));
        assert!(!tags_allowed(&[], &tags(&[("shared", "x")])));
    }

    #[test]
    fn tag_filters_need_a_key() {
        for ok in ["a", "a=b", "a=", "a=b=c"] {
            assert!(validate_tag_filter(ok).is_ok(), "{ok}");
        }
        for bad in ["", "=b", " a", "a =b", "a\n=b"] {
            assert!(validate_tag_filter(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn auth_methods_fit_their_backend_type() {
        let azure = SecretBackendAuth::Azure(AzureKeyVaultAuth {
            credentials: AzureCredentials::WorkloadIdentity(Default::default()),
        });
        let token = SecretBackendAuth::Token(VaultTokenAuth {
            token: StoredSecret::default(),
        });
        assert!(matches!(
            azure.connection(BackendType::AzureKeyVault),
            Some(SecretBackendConnection::AzureKeyVault(_))
        ));
        assert!(azure.connection(BackendType::Vault).is_none());
        assert!(matches!(
            token.connection(BackendType::OpenBao),
            Some(SecretBackendConnection::Vault(VaultAuthConfig::Token(_)))
        ));
        assert!(token.connection(BackendType::AzureKeyVault).is_none());
    }

    /// Saved backends store the Azure sign-in in this format
    #[test]
    fn azure_auth_stored_form() {
        let json = r#"{"method":"Azure","credentials":{"mode":"ServicePrincipal","tenant_id":"t","client_id":"c","client_secret":"s"}}"#;
        let mut auth: SecretBackendAuth = serde_json::from_str(json).unwrap();
        assert_eq!(serde_json::to_string(&auth).unwrap(), json);
        assert_eq!(auth.secret().unwrap().stored_value(), "s");
        auth.redact();
        assert_eq!(auth.secret().unwrap().stored_value(), "");
    }

    #[test]
    fn malformed_references_are_rejected() {
        for raw in [
            "vault-prod/secret/myapp",
            "://vault-prod/secret/myapp",
            "secret://vault-prod",
            "secret://vault-prod/",
            "secret://vault-prod/secret/",
            "secret://vault-prod//myapp#password",
            "secret://vault-prod/secret//myapp#password",
            "secret://vault-prod/secret/myapp/#password",
            "secret://vault-prod/secret/./myapp#password",
            "secret://vault-prod/secret/../myapp#password",
            "secret://vault-prod/secret/warpgate/../../other#password",
            "secret://vault-prod/../secret/myapp#password",
            "secret://vault-prod/secret/my%2fapp#password",
            "secret://vault-prod/secret/myapp?version=1#password",
            "secret://vault-prod/secret/my\\app#password",
            "secret://vault-prod/secret/myapp#",
            "vault://vault-prod/secret/myapp",
        ] {
            assert!(
                matches!(SecretRef::from_str(raw), Err(SecretError::InvalidRef(_))),
                "{raw}"
            );
        }
    }

    #[test]
    fn backend_name_with_separators_is_invalid() {
        for name in ["a#b", "a:b", "a b", "a/b", ""] {
            assert!(matches!(
                validate_backend_name(name),
                Err(SecretError::InvalidBackendName(_))
            ));
        }
        assert!(validate_backend_name("vault-prod.eu_1").is_ok());
        assert!(matches!(
            SecretRef::from_str("secret://a:b/secret/x"),
            Err(SecretError::InvalidBackendName(_))
        ));
        assert!(matches!(
            SecretRef::from_str("secret:///secret/myapp"),
            Err(SecretError::InvalidBackendName(_))
        ));
    }

    #[test]
    fn display_round_trips() {
        for raw in [
            "secret://vault-prod/kv/a/b#c",
            REFERENCE,
            "secret://kv/name",
            "secret://kv/name/version",
        ] {
            assert_eq!(SecretRef::from_str(raw).unwrap().to_string(), raw);
        }
    }

    #[test]
    fn plain_string_is_inline() {
        let v = MaybeSecretRef::from_str("hunter2").unwrap();
        assert_eq!(v.as_reference(), None);
        assert!(matches!(v, MaybeSecretRef::Inline(_)));
    }

    #[test]
    fn reference_scheme_is_a_reference() {
        let v = MaybeSecretRef::from_str(REFERENCE).unwrap();
        assert_eq!(v.as_reference().unwrap().to_string(), REFERENCE);
        assert!(matches!(
            MaybeSecretRef::from_str("secret://"),
            Err(SecretError::InvalidRef(_))
        ));
    }

    #[tokio::test]
    async fn stored_malformed_reference_is_kept_and_does_not_resolve() {
        let raw = "secret://broken";
        let v = MaybeSecretRef::from_stored(raw.to_owned());
        assert_eq!(v, MaybeSecretRef::Malformed(raw.to_owned()));
        assert_eq!(v.as_string(), raw);
        assert_eq!(
            serde_json::from_str::<MaybeSecretRef>(&format!("\"{raw}\"")).unwrap(),
            v
        );
        assert!(matches!(
            v.resolve(&StubBackend).await,
            Err(WarpgateError::SecretBackend(SecretError::InvalidRef(_)))
        ));
    }

    #[tokio::test]
    async fn default_is_empty_inline() {
        let v = MaybeSecretRef::default();
        assert_eq!(v.resolve(&NoBackend).await.unwrap().expose_secret(), "");
    }

    #[test]
    fn serializes_as_the_plain_string() {
        for raw in ["hunter2", REFERENCE] {
            let v = MaybeSecretRef::from_str(raw).unwrap();
            assert_eq!(serde_json::to_string(&v).unwrap(), format!("\"{raw}\""));
            let back: MaybeSecretRef = serde_json::from_str(&format!("\"{raw}\"")).unwrap();
            assert_eq!(back, v);
            let value: sea_orm::Value = v.clone().into();
            assert_eq!(value, sea_orm::Value::from(raw));
        }
    }

    struct StubBackend;

    #[async_trait]
    impl SecretResolver for StubBackend {
        async fn resolve(&self, reference: &SecretRef) -> Result<Secret<String>, SecretError> {
            Ok(Secret::new(format!("resolved:{reference}")))
        }
    }

    struct NoBackend;

    #[async_trait]
    impl SecretResolver for NoBackend {
        async fn resolve(&self, reference: &SecretRef) -> Result<Secret<String>, SecretError> {
            Err(SecretError::BackendNotConfigured {
                backend: reference.backend.clone(),
            })
        }
    }

    #[tokio::test]
    async fn resolve_inline_returns_value_without_touching_backend() {
        let v = MaybeSecretRef::from_str("hunter2").unwrap();
        assert_eq!(
            v.resolve(&NoBackend).await.unwrap().expose_secret(),
            "hunter2"
        );
    }

    #[tokio::test]
    async fn resolve_reference_forwards_to_backend() {
        let v = MaybeSecretRef::from_str(REFERENCE).unwrap();
        assert_eq!(
            v.resolve(&StubBackend).await.unwrap().expose_secret(),
            &format!("resolved:{REFERENCE}")
        );
        assert!(matches!(
            v.resolve(&NoBackend).await,
            Err(WarpgateError::SecretBackend(
                SecretError::BackendNotConfigured { .. }
            ))
        ));
    }

    fn item(n: usize, kind: ItemKind, allowed: bool) -> BackendItem {
        BackendItem {
            name: format!("{n:04}"),
            kind,
            tags: HashMap::new(),
            enabled: true,
            allowed,
        }
    }

    #[test]
    fn one_kind_does_not_crowd_out_another() {
        let mut listing = Listing::new(ListScope::All);
        assert!((0..MAX_LISTED).all(|n| listing.push(item(n, ItemKind::Secret, true))));
        assert!(!listing.truncated);
        assert!(!listing.push(item(MAX_LISTED, ItemKind::Secret, true)));
        assert!(listing.truncated);
        assert!(listing.push(item(0, ItemKind::Key, true)));
        assert_eq!(listing.items.len(), MAX_LISTED + 1);
    }

    #[test]
    fn items_out_of_scope_do_not_count_towards_the_cap() {
        let mut listing = Listing::new(ListScope::Usable);
        assert!((0..=MAX_LISTED).all(|n| listing.push(item(n, ItemKind::Secret, false))));
        assert!(listing.push(item(9999, ItemKind::Secret, true)));
        assert!(!listing.truncated);
        assert_eq!(listing.items.len(), 1);
    }

    #[tokio::test]
    async fn a_listing_out_of_time_keeps_what_it_found() {
        let late = || tokio::time::timeout(Duration::ZERO, std::future::pending());
        assert!(Listing::new(ListScope::All).finish(late().await).is_err());
        let mut listing = Listing::new(ListScope::All);
        listing.push(item(1, ItemKind::Secret, true));
        let listing = listing.finish(late().await).unwrap();
        assert!(listing.truncated);
        assert_eq!(listing.items.len(), 1);
    }

    #[test]
    fn a_certificate_names_one_account_and_a_short_key_id() {
        let long = "a".repeat(MAX_SSH_KEY_ID + 1);
        assert!(SshCertificateRequest::new("k", "root", &long[1..]).is_ok());
        for (principal, key_id) in [("", "id"), ("a,b", "id"), ("root", "a\n"), ("root", &long)] {
            assert!(
                matches!(
                    SshCertificateRequest::new("k", principal, key_id),
                    Err(SecretError::InvalidSshSigningRequest(_))
                ),
                "{principal:?} {key_id:?}"
            );
        }
    }
}
