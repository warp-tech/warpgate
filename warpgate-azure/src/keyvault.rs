use std::collections::HashMap;
use std::future::Future;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use azure_core::http::StatusCode;
use azure_core::time::OffsetDateTime;
use azure_security_keyvault_keys::models::{KeyClientSignOptions, SignParameters};
use azure_security_keyvault_keys::{KeyClient, KeyClientOptions};
use azure_security_keyvault_secrets::models::{
    SecretClientGetSecretOptions, SecretClientListSecretPropertiesOptions, SecretProperties,
};
use azure_security_keyvault_secrets::{SecretClient, SecretClientOptions};
use futures::TryStreamExt;
use russh::keys::PublicKey;
use tracing::info;
use warpgate_common::secrets::{NameAccess, access_for_name, item_allowed, tags_allowed};
use warpgate_common::{
    BackendItem, Health, ItemDetails, ItemKind, ItemVersion, Listing, Secret, SecretBackendConfig,
    SecretError, SecretRef, SecretResolver, VaultAuthConfig,
};
use warpgate_tls::TlsCryptoLevel;

use crate::blob::client_options;
use crate::credentials::token_credential;
use crate::ssh_ca::{CaKey, Unsigned};

/// The target's sshd logs the certificate key ID verbatim; this keeps a long
/// username from flooding that log.
const MAX_SSH_KEY_ID: usize = 256;

/// Versions of one secret a picker is offered
const MAX_VERSIONS: usize = 100;

/// Bounds every Key Vault round-trip, sign-in included, so a stalled endpoint
/// fails a connection attempt instead of holding it.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Resolves `secret://backend/name[/version]` against one Azure Key Vault.
pub struct KeyVaultBackend {
    name: String,
    client: SecretClient,
    keys: KeyClient,
    /// Secret and key names this backend may be asked for, and the tags that
    /// also admit one; both empty = any.
    allowed_paths: Vec<String>,
    allowed_tags: Vec<String>,
}

impl KeyVaultBackend {
    pub fn new(
        config: &SecretBackendConfig,
        crypto_level: TlsCryptoLevel,
    ) -> Result<Self, SecretError> {
        let VaultAuthConfig::Azure(auth) = &config.auth else {
            return Err(SecretError::Backend(
                "an Azure Key Vault backend signs in with Azure credentials".into(),
            ));
        };
        if !config.address.starts_with("https://") {
            return Err(SecretError::Backend(
                "the Key Vault URL must use https".into(),
            ));
        }
        let client_options = client_options(crypto_level)
            .map_err(|e| SecretError::Backend(format!("Key Vault client: {e}")))?;
        let credential = token_credential(&auth.credentials, &client_options)
            .map_err(|e| SecretError::Backend(format!("Azure credentials: {e}")))?;
        let keys = KeyClient::new(
            &config.address,
            credential.clone(),
            Some(KeyClientOptions {
                client_options: client_options.clone(),
                ..Default::default()
            }),
        )
        .map_err(|e| SecretError::Backend(format!("create Key Vault client: {e}")))?;
        let options = SecretClientOptions {
            client_options,
            ..Default::default()
        };
        let client = SecretClient::new(&config.address, credential, Some(options))
            .map_err(|e| SecretError::Backend(format!("create Key Vault client: {e}")))?;

        info!(address = %config.address, name = %config.name, "Azure Key Vault backend initialised");
        Ok(Self {
            name: config.name.clone(),
            client,
            keys,
            allowed_paths: config.allowed_paths.clone(),
            allowed_tags: config.allowed_tags.clone(),
        })
    }

    fn not_allowed(&self, path: &str) -> SecretError {
        SecretError::PathNotAllowed {
            backend: self.name.clone(),
            path: path.to_owned(),
        }
    }

    /// What a missing item is reported as. Where a tag admitted the name, not
    /// finding it must not tell a caller which names exist.
    fn missing(&self, access: NameAccess, path: &str) -> SecretError {
        if access == NameAccess::NeedsTags {
            self.not_allowed(path)
        } else {
            SecretError::NotFound {
                path: path.to_owned(),
            }
        }
    }

    fn tagged_allowed(&self, tags: Option<&HashMap<String, String>>) -> bool {
        tags.is_some_and(|tags| tags_allowed(&self.allowed_tags, tags))
    }

    /// Lists one page of secret names, which proves the vault is reachable and
    /// signs Warpgate in. A 403 still proves both, but is reported apart:
    /// access may be granted per secret rather than on the vault.
    pub async fn health(&self) -> Result<Health, SecretError> {
        let options = SecretClientListSecretPropertiesOptions {
            maxresults: Some(1),
            ..Default::default()
        };
        let result = timed(async {
            self.client
                .list_secret_properties(Some(options))?
                .into_pages()
                .try_next()
                .await
        })
        .await?;
        health_from(result.map(|_| ()))
    }

    fn item(
        &self,
        name: &str,
        kind: ItemKind,
        tags: Option<HashMap<String, String>>,
        enabled: bool,
    ) -> BackendItem {
        let tags = tags.unwrap_or_default();
        BackendItem {
            allowed: item_allowed(&self.allowed_paths, &self.allowed_tags, name, &tags),
            name: name.to_owned(),
            kind,
            tags,
            enabled,
        }
    }

    /// Every secret and key of the vault, each marked with whether the filters
    /// admit it. Needs permission to list, which resolving does not.
    pub async fn list(&self) -> Result<Listing, SecretError> {
        let failed = |e: azure_core::Error| SecretError::Backend(format!("Key Vault list: {e}"));
        timed(async {
            let mut listing = Listing::default();
            let mut secrets = self.client.list_secret_properties(None)?;
            while let Some(p) = secrets.try_next().await? {
                let (enabled, not_before, expires) = p
                    .attributes
                    .map(|a| (a.enabled, a.not_before, a.expires))
                    .unwrap_or_default();
                if let Some(name) = p.id.as_deref().and_then(last_segment)
                    && !listing.push(self.item(
                        name,
                        ItemKind::Secret,
                        p.tags,
                        usable(enabled, not_before, expires),
                    ))
                {
                    return Ok(listing);
                }
            }
            let mut keys = self.keys.list_key_properties(None)?;
            while let Some(p) = keys.try_next().await? {
                let (enabled, not_before, expires) = p
                    .attributes
                    .map(|a| (a.enabled, a.not_before, a.expires))
                    .unwrap_or_default();
                if let Some(name) = p.kid.as_deref().and_then(last_segment)
                    && !listing.push(self.item(
                        name,
                        ItemKind::Key,
                        p.tags,
                        usable(enabled, not_before, expires),
                    ))
                {
                    break;
                }
            }
            Ok(listing)
        })
        .await?
        .map(Listing::sorted)
        .map_err(failed)
    }

    /// The versions a reference to secret `name` can pin, and with
    /// `with_fields` the top-level keys of its JSON value. Never the value.
    pub async fn details(&self, name: &str, with_fields: bool) -> Result<ItemDetails, SecretError> {
        if !valid_name(name) {
            return Err(SecretError::InvalidRef(name.to_owned()));
        }
        let access = access_for_name(&self.allowed_paths, &self.allowed_tags, name);
        if access == NameAccess::Denied {
            return Err(self.not_allowed(name));
        }
        let mut found = timed(async {
            let versions = self.client.list_secret_properties_versions(name, None)?;
            admitted_versions(versions, access, &self.allowed_tags).await
        })
        .await?
        .map_err(|e| match e.http_status() {
            Some(StatusCode::NotFound) => self.missing(access, name),
            _ => SecretError::Backend(format!("Key Vault versions of {name}: {e}")),
        })?;
        // Only tags admit it, and no version carries one
        if access == NameAccess::NeedsTags && found.is_empty() {
            return Err(self.not_allowed(name));
        }
        found.sort_by_key(|(created, _)| std::cmp::Reverse(*created));

        let fields = if with_fields {
            let reference = SecretRef {
                backend: self.name.clone(),
                path: name.to_owned(),
                field: None,
            };
            json_keys(&reference, self.resolve(&reference).await?.expose_secret())?
        } else {
            vec![]
        };
        Ok(ItemDetails {
            versions: found.into_iter().map(|(_, v)| v).collect(),
            fields,
        })
    }

    /// Signs `public_key` (OpenSSH format) for `principal` with the Key Vault
    /// key `key_name`, returning the certificate in OpenSSH format. The key
    /// never leaves the vault: Warpgate builds the certificate, Key Vault signs
    /// its digest, and the result is refused unless it verifies.
    pub async fn sign_ssh_key(
        &self,
        key_name: &str,
        public_key: &str,
        principal: &str,
        key_id: &str,
    ) -> Result<String, SecretError> {
        let invalid = |what: String| SecretError::InvalidSshSigningRequest(what);
        if !valid_name(key_name) {
            return Err(invalid(format!("key name {key_name:?}")));
        }
        let access = access_for_name(&self.allowed_paths, &self.allowed_tags, key_name);
        if access == NameAccess::Denied {
            return Err(self.not_allowed(key_name));
        }
        if principal.is_empty()
            || principal.contains(',')
            || principal.chars().any(char::is_control)
        {
            return Err(invalid(format!("principal {principal:?}")));
        }
        if key_id.len() > MAX_SSH_KEY_ID || key_id.chars().any(char::is_control) {
            return Err(invalid(format!("key ID {key_id:?}")));
        }
        let subject =
            PublicKey::from_openssh(public_key).map_err(|e| invalid(format!("public key: {e}")))?;

        let failed = |e: azure_core::Error| match e.http_status() {
            Some(StatusCode::NotFound) => self.missing(access, key_name),
            _ => SecretError::Backend(format!("Key Vault key {key_name}: {e}")),
        };
        let bundle = timed(async { self.keys.get_key(key_name, None).await?.into_model() })
            .await?
            .map_err(failed)?;
        if access == NameAccess::NeedsTags && !self.tagged_allowed(bundle.tags.as_ref()) {
            return Err(self.not_allowed(key_name));
        }
        let key = bundle.key.ok_or_else(|| SecretError::NotFound {
            path: key_name.to_owned(),
        })?;
        let ca = CaKey::from_jwk(&key).map_err(SecretError::Backend)?;
        // Signs with the version whose public key was just read, so a rotation
        // in between cannot pair one version's signature with another's key.
        let version = key
            .kid
            .as_deref()
            .and_then(|kid| kid.rsplit('/').next())
            .map(str::to_owned);

        let unsigned = Unsigned::new(subject.key_data(), principal, key_id, SystemTime::now());
        let digest = ca.digest(&unsigned.to_be_signed(&ca).map_err(SecretError::Backend)?);
        let parameters = SignParameters {
            algorithm: Some(ca.algorithm()),
            value: Some(digest),
        };
        let options = KeyClientSignOptions {
            key_version: version,
            ..Default::default()
        };
        let signed = timed(async {
            self.keys
                .sign(key_name, parameters.try_into()?, Some(options))
                .await?
                .into_model()
        })
        .await?
        .map_err(failed)?
        .result
        .ok_or_else(|| SecretError::Backend("Key Vault returned no signature".into()))?;

        let certificate = unsigned
            .sign(&ca, ca.signature(&signed).map_err(SecretError::Backend)?)
            .map_err(SecretError::Backend)?;
        certificate
            .to_openssh()
            .map_err(|e| SecretError::Backend(format!("encode the certificate: {e}")))
    }
}

#[async_trait]
impl SecretResolver for KeyVaultBackend {
    async fn resolve(&self, reference: &SecretRef) -> Result<Secret<String>, SecretError> {
        let (name, version) = secret_location(reference)?;
        let access = access_for_name(&self.allowed_paths, &self.allowed_tags, &reference.path);
        if access == NameAccess::Denied {
            return Err(self.not_allowed(&reference.path));
        }

        let options = SecretClientGetSecretOptions {
            secret_version: version.map(str::to_owned),
            ..Default::default()
        };
        let secret = timed(async {
            self.client
                .get_secret(name, Some(options))
                .await?
                .into_model()
        })
        .await?
        .map_err(|e| match e.http_status() {
            Some(StatusCode::NotFound) => self.missing(access, &reference.path),
            _ => SecretError::Backend(format!("Key Vault read {}: {e}", reference.path)),
        })?;

        if access == NameAccess::NeedsTags && !self.tagged_allowed(secret.tags.as_ref()) {
            return Err(self.not_allowed(&reference.path));
        }
        let value = secret.value.ok_or_else(|| SecretError::NotFound {
            path: reference.path.clone(),
        })?;
        match &reference.field {
            None => Ok(Secret::new(value)),
            Some(field) => json_field(reference, &value, field).map(Secret::new),
        }
    }
}

/// `#field` reads one field of a secret whose value is a JSON object, the way
/// Vault reads one field of a KV entry.
fn json_field(reference: &SecretRef, value: &str, field: &str) -> Result<String, SecretError> {
    let object: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(value).map_err(|_| {
            SecretError::InvalidRef(format!(
                "{reference}: Key Vault secret {} is not a JSON object, so it has no field {field:?}",
                reference.path
            ))
        })?;
    match object.get(field) {
        Some(serde_json::Value::String(s)) => Ok(s.clone()),
        Some(other) => Ok(other.to_string()),
        None => Err(SecretError::NotFound {
            path: format!("{}#{field}", reference.path),
        }),
    }
}

/// The keys of a secret whose value is a JSON object
fn json_keys(reference: &SecretRef, value: &str) -> Result<Vec<String>, SecretError> {
    serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(value)
        .map(|object| object.keys().cloned().collect())
        .map_err(|_| {
            SecretError::InvalidRef(format!(
                "{reference}: Key Vault secret {} is not a JSON object",
                reference.path
            ))
        })
}

/// An item id ends with its name, or with its version after the name
fn last_segment(id: &str) -> Option<&str> {
    id.rsplit('/').next().filter(|s| !s.is_empty())
}

/// Not disabled, already valid and not expired
fn usable(
    enabled: Option<bool>,
    not_before: Option<OffsetDateTime>,
    expires: Option<OffsetDateTime>,
) -> bool {
    let now = OffsetDateTime::now_utc();
    enabled != Some(false) && not_before.is_none_or(|t| t <= now) && expires.is_none_or(|t| t > now)
}

/// The first [`MAX_VERSIONS`] versions the filters admit. The rest are not
/// fetched: each page is a round-trip.
async fn admitted_versions<S>(
    mut versions: S,
    access: NameAccess,
    allowed_tags: &[String],
) -> Result<Vec<(Option<OffsetDateTime>, ItemVersion)>, azure_core::Error>
where
    S: futures::Stream<Item = Result<SecretProperties, azure_core::Error>> + Unpin,
{
    let mut found = Vec::new();
    while found.len() < MAX_VERSIONS
        && let Some(p) = versions.try_next().await?
    {
        let attributes = p.attributes.unwrap_or_default();
        let tags = p.tags.unwrap_or_default();
        let admitted = access == NameAccess::Allowed || tags_allowed(allowed_tags, &tags);
        let Some(version) = p.id.as_deref().and_then(last_segment) else {
            continue;
        };
        if admitted {
            found.push((
                attributes.created,
                ItemVersion {
                    version: version.to_owned(),
                    enabled: usable(
                        attributes.enabled,
                        attributes.not_before,
                        attributes.expires,
                    ),
                },
            ));
        }
    }
    Ok(found)
}

async fn timed<T>(request: impl Future<Output = T>) -> Result<T, SecretError> {
    tokio::time::timeout(REQUEST_TIMEOUT, request)
        .await
        .map_err(|_| SecretError::Backend("Key Vault did not answer in time".into()))
}

/// The characters Key Vault allows in a secret or key name.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 127
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn health_from(result: Result<(), azure_core::Error>) -> Result<Health, SecretError> {
    match result {
        Ok(()) => Ok(Health::Healthy),
        Err(e) if e.http_status() == Some(StatusCode::Forbidden) => Ok(Health::NotAuthorised),
        Err(e) => Err(SecretError::Backend(format!("Key Vault check: {e}"))),
    }
}

/// `name[/version]`. Both are interpolated into the request path, so they are
/// held to the characters Key Vault allows.
fn secret_location(reference: &SecretRef) -> Result<(&str, Option<&str>), SecretError> {
    let invalid = || SecretError::InvalidRef(reference.to_string());
    let (name, version) = match reference.path.split_once('/') {
        Some((name, version)) => (name, Some(version)),
        None => (&*reference.path, None),
    };
    let name_ok = valid_name(name);
    let version_ok = version.is_none_or(|v| v.chars().all(|c| c.is_ascii_alphanumeric()));
    if !name_ok || !version_ok {
        return Err(invalid());
    }
    Ok((name, version))
}

#[cfg(test)]
mod tests {
    use warpgate_common::{AzureCredentials, AzureKeyVaultAuth, StoredSecret, VaultTokenAuth};

    use super::*;

    fn location(raw: &str) -> Result<(String, Option<String>), SecretError> {
        let reference: SecretRef = raw.parse().unwrap();
        secret_location(&reference)
            .map(|(name, version)| (name.to_owned(), version.map(str::to_owned)))
    }

    fn properties(
        n: usize,
        tags: serde_json::Value,
    ) -> Result<SecretProperties, azure_core::Error> {
        Ok(serde_json::from_value(serde_json::json!({
            "id": format!("https://v.vault.azure.net/secrets/s/{n:032x}"),
            "tags": tags,
        }))
        .unwrap())
    }

    #[tokio::test]
    async fn versions_are_read_only_as_far_as_the_cap() {
        let read = std::sync::atomic::AtomicUsize::new(0);
        let pages = futures::stream::iter((0..MAX_VERSIONS * 3).map(|n| {
            read.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            properties(n, serde_json::json!({}))
        }));
        let found = admitted_versions(Box::pin(pages), NameAccess::Allowed, &[])
            .await
            .unwrap();
        assert_eq!(found.len(), MAX_VERSIONS);
        // Not one page more than needed was asked for
        assert_eq!(read.load(std::sync::atomic::Ordering::SeqCst), MAX_VERSIONS);
    }

    #[tokio::test]
    async fn versions_the_tags_do_not_admit_are_skipped_not_counted() {
        let tag = |n, team: &str| properties(n, serde_json::json!({ "team": team }));
        let pages = futures::stream::iter(vec![tag(1, "b"), tag(2, "a"), tag(3, "b")]);
        let found = admitted_versions(
            Box::pin(pages),
            NameAccess::NeedsTags,
            &["team=a".to_owned()],
        )
        .await
        .unwrap();
        assert_eq!(found.len(), 1);
    }

    #[test]
    fn a_refused_listing_is_reachable_but_not_authorised() {
        let status = |status| {
            azure_core::error::ErrorKind::HttpResponse {
                status,
                error_code: None,
                raw_response: None,
            }
            .into_error()
        };
        assert_eq!(health_from(Ok(())).unwrap(), Health::Healthy);
        assert_eq!(
            health_from(Err(status(StatusCode::Forbidden))).unwrap(),
            Health::NotAuthorised
        );
        assert!(health_from(Err(status(StatusCode::Unauthorized))).is_err());
        assert!(health_from(Err(status(StatusCode::InternalServerError))).is_err());
    }

    #[test]
    fn references_name_a_secret_and_optionally_a_version() {
        assert_eq!(
            location("secret://kv/db-password").unwrap(),
            ("db-password".into(), None)
        );
        assert_eq!(
            location("secret://kv/db-password/0f1e2d3c").unwrap(),
            ("db-password".into(), Some("0f1e2d3c".into()))
        );
    }

    #[test]
    fn a_field_names_a_json_member() {
        assert_eq!(
            location("secret://kv/db#password").unwrap(),
            ("db".into(), None)
        );
        let r: SecretRef = "secret://kv/db#password".parse().unwrap();
        let value = r#"{"password":"hunter2","port":5432}"#;
        assert_eq!(json_field(&r, value, "password").unwrap(), "hunter2");
        assert_eq!(json_field(&r, value, "port").unwrap(), "5432");
        assert!(matches!(
            json_field(&r, value, "user"),
            Err(SecretError::NotFound { path }) if path == "db#user"
        ));
        for not_an_object in ["hunter2", "[1]", "\"s\""] {
            assert!(
                matches!(
                    json_field(&r, not_an_object, "password"),
                    Err(SecretError::InvalidRef(_))
                ),
                "{not_an_object}"
            );
        }
    }

    #[test]
    fn unsafe_references_are_rejected() {
        for raw in [
            "secret://kv/db/v1/extra",
            "secret://kv/db_password",
            "secret://kv/db.password",
            "secret://kv/db/v-1",
            &format!("secret://kv/{}", "a".repeat(128)),
        ] {
            assert!(
                matches!(location(raw), Err(SecretError::InvalidRef(_))),
                "{raw}"
            );
        }
    }

    fn config(address: &str, auth: VaultAuthConfig) -> SecretBackendConfig {
        SecretBackendConfig {
            name: "kv".into(),
            address: address.into(),
            namespace: None,
            auth,
            tls_skip_verify: false,
            allowed_paths: vec!["db-password".into()],
            allowed_tags: vec![],
        }
    }

    fn azure() -> VaultAuthConfig {
        VaultAuthConfig::Azure(AzureKeyVaultAuth {
            credentials: AzureCredentials::ManagedIdentity(Default::default()),
        })
    }

    #[test]
    fn needs_azure_credentials_and_https() {
        let token = VaultAuthConfig::Token(VaultTokenAuth {
            token: StoredSecret::default(),
        });
        assert!(
            KeyVaultBackend::new(
                &config("https://v.vault.azure.net", token),
                TlsCryptoLevel::Normal
            )
            .is_err()
        );
        assert!(
            KeyVaultBackend::new(
                &config("http://v.vault.azure.net", azure()),
                TlsCryptoLevel::Normal
            )
            .is_err()
        );
    }

    fn backend(allowed_tags: Vec<String>) -> KeyVaultBackend {
        let mut config = config("https://v.vault.azure.net", azure());
        config.allowed_tags = allowed_tags;
        KeyVaultBackend::new(&config, TlsCryptoLevel::Normal).unwrap()
    }

    #[test]
    fn a_disabled_expired_or_future_item_is_not_usable() {
        let now = OffsetDateTime::now_utc();
        let day = azure_core::time::Duration::days(1);
        assert!(usable(None, None, None));
        assert!(usable(Some(true), Some(now - day), Some(now + day)));
        assert!(!usable(Some(false), None, None));
        assert!(!usable(None, None, Some(now - day)));
        assert!(!usable(None, Some(now + day), None));
    }

    #[test]
    fn items_are_marked_with_what_the_filters_admit() {
        let b = backend(vec!["team=a".into()]);
        let tagged = |team: &str| Some(HashMap::from([("team".to_owned(), team.to_owned())]));
        // db-password is admitted by prefix, the others by their tags
        assert!(b.item("db-password", ItemKind::Secret, None, true).allowed);
        assert!(b.item("x", ItemKind::Key, tagged("a"), true).allowed);
        assert!(!b.item("x", ItemKind::Key, tagged("b"), true).allowed);
        assert!(!b.item("x", ItemKind::Secret, None, true).allowed);
    }

    #[test]
    fn the_fields_of_a_json_secret_are_listed_without_values() {
        let reference = location_ref("kv", "db");
        let mut fields = json_keys(&reference, r#"{"user":"u","password":"hunter2"}"#).unwrap();
        fields.sort();
        assert_eq!(fields, ["password", "user"]);
        assert!(matches!(
            json_keys(&reference, "plain"),
            Err(SecretError::InvalidRef(_))
        ));
        assert_eq!(
            last_segment("https://v.vault.azure.net/secrets/db"),
            Some("db")
        );
    }

    fn location_ref(backend: &str, path: &str) -> SecretRef {
        SecretRef {
            backend: backend.into(),
            path: path.into(),
            field: None,
        }
    }

    #[test]
    fn a_missing_item_admitted_by_tag_looks_like_a_refusal() {
        let b = backend(vec!["team=a".into()]);
        assert!(matches!(
            b.missing(NameAccess::NeedsTags, "x"),
            SecretError::PathNotAllowed { .. }
        ));
        assert!(matches!(
            b.missing(NameAccess::Allowed, "x"),
            SecretError::NotFound { .. }
        ));
    }

    /// Checked before any request, so this needs no vault.
    #[tokio::test]
    async fn a_long_certificate_key_id_is_refused() {
        async fn refusal(b: &KeyVaultBackend, id: String) -> String {
            match b
                .sign_ssh_key("db-password", "not a key", "root", &id)
                .await
            {
                Err(SecretError::InvalidSshSigningRequest(what)) => what,
                other => panic!("{other:?}"),
            }
        }
        let b = backend(vec![]);
        assert!(
            refusal(&b, "a".repeat(MAX_SSH_KEY_ID))
                .await
                .contains("public key")
        );
        assert!(
            refusal(&b, "a".repeat(MAX_SSH_KEY_ID + 1))
                .await
                .contains("key ID")
        );
    }

    /// Checked before any request, so this needs no vault.
    #[tokio::test]
    async fn names_outside_allowed_paths_are_refused() {
        let backend = KeyVaultBackend::new(
            &config("https://v.vault.azure.net", azure()),
            TlsCryptoLevel::Normal,
        )
        .unwrap();
        for raw in ["secret://kv/db-password-admin", "secret://kv/other"] {
            let reference: SecretRef = raw.parse().unwrap();
            assert!(
                matches!(
                    backend.resolve(&reference).await,
                    Err(SecretError::PathNotAllowed { .. })
                ),
                "{raw}"
            );
        }
    }
}
