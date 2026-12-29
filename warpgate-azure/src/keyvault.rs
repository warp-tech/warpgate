use std::collections::HashMap;
use std::future::Future;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use azure_core::error::ErrorKind;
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
use tracing::{info, warn};
use warpgate_common::secrets::{
    LIST_DEADLINE, NameAccess, access_for_name, field_value, item_allowed, tags_allowed,
};
use warpgate_common::{
    AzureCredentials, BackendItem, Health, ItemDetails, ItemKind, ItemVersion, ListScope, Listing,
    Secret, SecretBackendConfig, SecretError, SecretRef, SecretResolver, SshCertificateRequest,
};
use warpgate_tls::TlsCryptoLevel;

use crate::blob::client_options;
use crate::credentials::token_credential;
use crate::ssh_ca::{CaKey, Unsigned};

/// The most versions of one secret that a picker shows
const MAX_VERSIONS: usize = 100;

/// Applies to every Key Vault request, sign-in included. A stalled endpoint must
/// not block a connection attempt
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Resolves `secret://backend/name[/version]` against one Azure Key Vault
pub struct KeyVaultBackend {
    name: String,
    client: SecretClient,
    keys: KeyClient,
    /// Exact secret and key names. If this and `allowed_tags` are both empty,
    /// every name is allowed
    allowed_paths: Vec<String>,
    allowed_tags: Vec<String>,
}

impl KeyVaultBackend {
    /// Checks that `reference` has the form `name[/version]`
    pub fn check_reference(reference: &SecretRef) -> Result<(), SecretError> {
        secret_location(reference).map(|_| ())
    }

    pub fn new(
        config: &SecretBackendConfig,
        credentials: &AzureCredentials,
        crypto_level: TlsCryptoLevel,
    ) -> Result<Self, SecretError> {
        if !config.address.starts_with("https://") {
            return Err(SecretError::Backend(
                "the Key Vault URL must use https".into(),
            ));
        }
        let client_options = client_options(crypto_level)
            .map_err(|e| SecretError::Backend(format!("Key Vault client: {e}")))?;
        let credential = token_credential(credentials, &client_options)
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

    /// With tag filters, a missing item is reported as not allowed. Otherwise the
    /// error would reveal which names exist
    fn missing(&self, access: NameAccess, path: &str) -> SecretError {
        if access == NameAccess::NeedsTags {
            self.not_allowed(path)
        } else {
            SecretError::NotFound {
                path: path.to_owned(),
            }
        }
    }

    /// Key Vault answers 403 for a disabled item. With tag filters that is also
    /// reported as not allowed, because it would reveal that the name exists
    fn request_error(
        &self,
        access: NameAccess,
        path: &str,
        request: &str,
        error: &azure_core::Error,
    ) -> SecretError {
        if error.http_status() == Some(StatusCode::NotFound) {
            self.missing(access, path)
        } else if access == NameAccess::NeedsTags && is_unauthorised(error) {
            warn!(%error, "{request}: refused before its tags could be read");
            self.not_allowed(path)
        } else {
            SecretError::Backend(format!("{request}: {error}"))
        }
    }

    fn tagged_allowed(&self, tags: Option<&HashMap<String, String>>) -> bool {
        tags.is_some_and(|tags| tags_allowed(&self.allowed_tags, tags))
    }

    /// Lists one page of secret names. A 403 also proves that the vault answers
    /// and accepts the sign-in, because access may be granted per secret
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

    /// Lists the secrets and keys of the vault. This needs the list permission,
    /// which resolving does not. A kind that may not be listed is skipped
    pub async fn list(&self, scope: ListScope) -> Result<Listing, SecretError> {
        let mut listing = Listing::new(scope);
        let outcome = tokio::time::timeout(LIST_DEADLINE, async {
            let secrets = self.list_secrets(&mut listing).await;
            skip_unauthorised(secrets, "secrets", &mut listing)?;
            let keys = self.list_keys(&mut listing).await;
            skip_unauthorised(keys, "keys", &mut listing)
        })
        .await;
        listing.finish(outcome)
    }

    async fn list_secrets(&self, listing: &mut Listing) -> Result<(), azure_core::Error> {
        let mut secrets = self.client.list_secret_properties(None)?;
        while let Some(p) = secrets.try_next().await? {
            let a = p.attributes.unwrap_or_default();
            if let Some(name) = p.id.as_deref().and_then(last_segment)
                && !listing.push(self.item(
                    name,
                    ItemKind::Secret,
                    p.tags,
                    usable(a.enabled, a.not_before, a.expires),
                ))
            {
                break;
            }
        }
        Ok(())
    }

    async fn list_keys(&self, listing: &mut Listing) -> Result<(), azure_core::Error> {
        let mut keys = self.keys.list_key_properties(None)?;
        while let Some(p) = keys.try_next().await? {
            let a = p.attributes.unwrap_or_default();
            if let Some(name) = p.kid.as_deref().and_then(last_segment)
                && !listing.push(self.item(
                    name,
                    ItemKind::Key,
                    p.tags,
                    usable(a.enabled, a.not_before, a.expires),
                ))
            {
                break;
            }
        }
        Ok(())
    }

    /// The versions of secret `name` and, with `with_fields`, the top-level keys
    /// of its JSON value. The keys are read from `version`, or from the newest
    /// version if it is `None`
    pub async fn details(
        &self,
        name: &str,
        version: Option<&str>,
        with_fields: bool,
    ) -> Result<ItemDetails, SecretError> {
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
        .map_err(|e| {
            self.request_error(access, name, &format!("Key Vault versions of {name}"), &e)
        })?;
        if access == NameAccess::NeedsTags && found.is_empty() {
            return Err(self.not_allowed(name));
        }
        found.sort_by_key(|(created, _)| std::cmp::Reverse(*created));

        let fields = if with_fields {
            let reference = SecretRef {
                backend: self.name.clone(),
                path: version.map_or_else(|| name.to_owned(), |v| format!("{name}/{v}")),
                field: None,
            };
            json_object(&reference, self.resolve(&reference).await?.expose_secret())?
                .into_iter()
                .map(|(key, _)| key)
                .collect()
        } else {
            vec![]
        };
        Ok(ItemDetails {
            versions: found.into_iter().map(|(_, v)| v).collect(),
            fields,
        })
    }

    /// Signs an SSH user certificate with the Key Vault key `key_name` and returns
    /// it in OpenSSH format. The private key never leaves the vault
    pub async fn sign_ssh_key(
        &self,
        key_name: &str,
        request: SshCertificateRequest<'_>,
    ) -> Result<String, SecretError> {
        let invalid = |what: String| SecretError::InvalidSshSigningRequest(what);
        if !valid_name(key_name) {
            return Err(invalid(format!("key name {key_name:?}")));
        }
        let access = access_for_name(&self.allowed_paths, &self.allowed_tags, key_name);
        if access == NameAccess::Denied {
            return Err(self.not_allowed(key_name));
        }
        let subject = PublicKey::from_openssh(request.public_key())
            .map_err(|e| invalid(format!("public key: {e}")))?;

        let failed = |access: NameAccess, e: azure_core::Error| {
            self.request_error(access, key_name, &format!("Key Vault key {key_name}"), &e)
        };
        let bundle = timed(async { self.keys.get_key(key_name, None).await?.into_model() })
            .await?
            .map_err(|e| failed(access, e))?;
        if access == NameAccess::NeedsTags && !self.tagged_allowed(bundle.tags.as_ref()) {
            return Err(self.not_allowed(key_name));
        }
        let key = bundle.key.ok_or_else(|| SecretError::NotFound {
            path: key_name.to_owned(),
        })?;
        let ca = CaKey::from_jwk(&key).map_err(SecretError::Backend)?;
        // Pins the version whose public key was just read. The key may be rotated
        // before the signing request
        let version = key
            .kid
            .as_deref()
            .and_then(|kid| kid.rsplit('/').next())
            .map(str::to_owned);

        let unsigned = Unsigned::new(
            subject.key_data(),
            request.principal(),
            request.key_id(),
            SystemTime::now(),
        );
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
        // The filters have already allowed the key, and the real error may be shown
        .map_err(|e| failed(NameAccess::Allowed, e))?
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
        .map_err(|e| {
            self.request_error(
                access,
                &reference.path,
                &format!("Key Vault read {}", reference.path),
                &e,
            )
        })?;

        if access == NameAccess::NeedsTags && !self.tagged_allowed(secret.tags.as_ref()) {
            return Err(self.not_allowed(&reference.path));
        }
        let value = secret.value.ok_or_else(|| SecretError::NotFound {
            path: reference.path.clone(),
        })?;
        match &reference.field {
            None => Ok(Secret::new(value)),
            Some(field) => json_field(reference, &value, field),
        }
    }
}

/// Reads one field of a secret whose value is a JSON object
fn json_field(
    reference: &SecretRef,
    value: &str,
    field: &str,
) -> Result<Secret<String>, SecretError> {
    json_object(reference, value)?
        .get(field)
        .map(field_value)
        .ok_or_else(|| SecretError::NotFound {
            path: format!("{}#{field}", reference.path),
        })
}

fn json_object(
    reference: &SecretRef,
    value: &str,
) -> Result<serde_json::Map<String, serde_json::Value>, SecretError> {
    serde_json::from_str(value).map_err(|_| {
        SecretError::InvalidRef(format!(
            "{reference}: Key Vault secret {} is not a JSON object, so it has no fields",
            reference.path
        ))
    })
}

/// Item IDs end with `name` or `name/version`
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

/// The first [`MAX_VERSIONS`] versions that the filters allow. Later pages are
/// not fetched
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

/// Key Vault only allows these characters in a secret or key name
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 127
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// Whether the identity lacks a permission. Key Vault also answers 403 when its
/// firewall blocks Warpgate, which does not count
fn is_unauthorised(error: &azure_core::Error) -> bool {
    let ErrorKind::HttpResponse {
        status: StatusCode::Forbidden,
        raw_response,
        ..
    } = error.kind()
    else {
        return false;
    };
    let body: Option<serde_json::Value> = raw_response
        .as_ref()
        .and_then(|response| serde_json::from_slice(response.body()).ok());
    let reason = body
        .as_ref()
        .and_then(|body| body.pointer("/error/innererror/code"))
        .and_then(serde_json::Value::as_str);
    !matches!(
        reason,
        Some("ForbiddenByFirewall" | "ForbiddenByConnection")
    )
}

fn skip_unauthorised(
    result: Result<(), azure_core::Error>,
    kind: &str,
    listing: &mut Listing,
) -> Result<(), SecretError> {
    match result {
        Err(e) if is_unauthorised(&e) => {
            listing.skipped.push(kind.to_owned());
            Ok(())
        }
        other => other.map_err(|e| SecretError::Backend(format!("Key Vault list {kind}: {e}"))),
    }
}

fn health_from(result: Result<(), azure_core::Error>) -> Result<Health, SecretError> {
    match result {
        Ok(()) => Ok(Health::Healthy),
        Err(e) if is_unauthorised(&e) => Ok(Health::NotAuthorised),
        Err(e) => Err(SecretError::Backend(format!("Key Vault check: {e}"))),
    }
}

/// Splits `name[/version]`. Both parts end up in the request path and may only
/// contain the characters that Key Vault allows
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
    use azure_core::http::RawResponse;
    use warpgate_common::SecretBackendConnection;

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
        // No page is fetched after the limit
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
        let answer = |status, body: &'static str| {
            ErrorKind::HttpResponse {
                status,
                error_code: None,
                raw_response: Some(Box::new(RawResponse::from_bytes(
                    status,
                    Default::default(),
                    body,
                ))),
            }
            .into_error()
        };
        let status = |status| answer(status, "");
        assert_eq!(health_from(Ok(())).unwrap(), Health::Healthy);
        assert_eq!(
            health_from(Err(status(StatusCode::Forbidden))).unwrap(),
            Health::NotAuthorised
        );
        let forbidden = |reason| {
            let body = match reason {
                "rbac" => {
                    r#"{"error":{"code":"Forbidden","innererror":{"code":"ForbiddenByRbac"}}}"#
                }
                _ => {
                    r#"{"error":{"code":"Forbidden","innererror":{"code":"ForbiddenByFirewall"}}}"#
                }
            };
            health_from(Err(answer(StatusCode::Forbidden, body)))
        };
        assert_eq!(forbidden("rbac").unwrap(), Health::NotAuthorised);
        // A network block is an error, not a missing permission
        assert!(forbidden("firewall").is_err());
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
        let read = |field| {
            json_field(&r, value, field)
                .unwrap()
                .expose_secret()
                .clone()
        };
        assert_eq!(read("password"), "hunter2");
        assert_eq!(read("port"), "5432");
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

    fn config(address: &str) -> SecretBackendConfig {
        SecretBackendConfig {
            name: "kv".into(),
            address: address.into(),
            namespace: None,
            connection: SecretBackendConnection::AzureKeyVault(credentials()),
            tls_skip_verify: false,
            allowed_paths: vec!["db-password".into()],
            allowed_tags: vec![],
        }
    }

    fn credentials() -> AzureCredentials {
        AzureCredentials::ManagedIdentity(Default::default())
    }

    fn connect(config: &SecretBackendConfig) -> Result<KeyVaultBackend, SecretError> {
        KeyVaultBackend::new(config, &credentials(), TlsCryptoLevel::Normal)
    }

    #[test]
    fn needs_https() {
        assert!(connect(&config("https://v.vault.azure.net")).is_ok());
        assert!(connect(&config("http://v.vault.azure.net")).is_err());
    }

    fn backend(allowed_tags: Vec<String>) -> KeyVaultBackend {
        let mut config = config("https://v.vault.azure.net");
        config.allowed_tags = allowed_tags;
        connect(&config).unwrap()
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
        // db-password is allowed by name, the others by their tags
        assert!(b.item("db-password", ItemKind::Secret, None, true).allowed);
        assert!(b.item("x", ItemKind::Key, tagged("a"), true).allowed);
        assert!(!b.item("x", ItemKind::Key, tagged("b"), true).allowed);
        assert!(!b.item("x", ItemKind::Secret, None, true).allowed);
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
        // Key Vault answers 403 for a disabled item
        let forbidden = ErrorKind::HttpResponse {
            status: StatusCode::Forbidden,
            error_code: None,
            raw_response: None,
        }
        .into_error();
        assert!(matches!(
            b.request_error(NameAccess::NeedsTags, "x", "read x", &forbidden),
            SecretError::PathNotAllowed { .. }
        ));
        assert!(matches!(
            b.request_error(NameAccess::Allowed, "x", "read x", &forbidden),
            SecretError::Backend(_)
        ));
    }

    /// Needs no vault because names are checked before any request
    #[tokio::test]
    async fn names_outside_allowed_paths_are_refused() {
        let backend = backend(vec![]);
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
