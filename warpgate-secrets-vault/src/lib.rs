use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures::{StreamExt, stream};
use tokio::sync::{Mutex, RwLock};
use tracing::{debug, error, info, warn};
use vaultrs::api::ssh::requests::SignSSHKeyRequest;
use vaultrs::api::ssh::responses::SignSSHKeyResponse;
use vaultrs::client::{Client, VaultClient, VaultClientSettingsBuilder};
use vaultrs::error::ClientError;
use warpgate_common::secrets::{
    LIST_DEADLINE, NameAccess, access_for_name, field_value, item_allowed, tags_allowed,
};
use warpgate_common::{
    BackendItem, Health, ItemKind, ListScope, Listing, Secret, SecretBackendConfig, SecretError,
    SecretRef, SecretResolver, SshCertificateRequest, StoredSecret, VaultAppRoleAuth,
    VaultAuthConfig, VaultKubernetesAuth, VaultTokenAuth,
};
use warpgate_tls::{ServerVerification, TlsCryptoLevel, UnencryptedHttp, http_client_builder};

type SecretDataMap = HashMap<String, serde_json::Value>;

/// Bounds every Vault round-trip so a stalled server fails a connection
/// attempt instead of holding it (and everything queued behind it) forever.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// A denied read triggers one re-login; further denials within this window
/// are reported as-is, so a misconfigured policy can't burn AppRole secret-id
/// uses or pile up tokens at connection rate.
const REAUTH_MIN_INTERVAL: Duration = Duration::from_secs(30);
/// Where a pod's service account token is mounted.
const KUBERNETES_JWT_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";
/// Without it, a role that sets no `ttl` signs for the mount's default, 768h.
const CERTIFICATE_TTL: &str = "5m";
/// The deepest KV folder that a listing opens
const MAX_LIST_DEPTH: usize = 8;
/// The most requests that one listing makes. The cap on items does not limit the
/// number of folders that are opened
const MAX_LIST_REQUESTS: usize = 1000;
const PARALLEL_TAG_READS: usize = 8;

pub struct VaultBackend {
    name: String,
    /// Readers share the client; only (re)authentication takes the write lock.
    client: Arc<RwLock<VaultClient>>,
    auth_config: VaultAuthConfig,
    /// Path prefixes this backend may be asked for, from the config, empty =
    /// any: `mount/path` for a KV read, `mount/sign/role` for SSH signing.
    allowed_paths: Vec<String>,
    /// Custom metadata that also allows a KV entry
    allowed_tags: Vec<String>,
    last_reauth: Mutex<Option<Instant>>,
}

impl VaultBackend {
    /// Checks that `reference` has the form `mount/path#field`
    pub fn check_reference(reference: &SecretRef) -> Result<(), SecretError> {
        KvEntry::of(reference).map(|_| ())
    }

    pub async fn new(
        config: &SecretBackendConfig,
        auth: &VaultAuthConfig,
        crypto_level: TlsCryptoLevel,
    ) -> Result<Self, SecretError> {
        if !config.address.starts_with("https://") {
            warn!(
                address = %config.address,
                name = %config.name,
                "Vault backend address is not https; the token is sent in clear",
            );
        }

        let mut builder = VaultClientSettingsBuilder::default();
        builder.address(&config.address);
        // Set explicitly so vaultrs does not read VAULT_TOKEN, VAULT_CACERT,
        // VAULT_CAPATH, VAULT_CLIENT_CERT, VAULT_CLIENT_KEY or VAULT_SKIP_VERIFY.
        // Its own HTTP client is replaced below, but building it still loads
        // the files those name
        builder.token("");
        builder.ca_certs(Vec::new());
        builder.identity(None);
        builder.verify(true);

        if let Some(ns) = &config.namespace {
            builder.set_namespace(ns.clone());
        }

        let settings = builder
            .build()
            .map_err(|e| SecretError::Backend(format!("build Vault client: {e}")))?;

        let mut client = VaultClient::new(settings)
            .map_err(|e| SecretError::Backend(format!("create Vault client: {e}")))?;
        // vaultrs has no TLS setting beyond certificate checking
        client.http.http = http_client_builder(
            ServerVerification::system_roots_if(!config.tls_skip_verify),
            crypto_level,
            UnencryptedHttp::Refuse,
        )
        .map_err(|e| SecretError::Backend(format!("set up Vault TLS: {e}")))?
        .timeout(REQUEST_TIMEOUT)
        .build()
        .map_err(|e| SecretError::Backend(format!("create Vault client: {e}")))?;

        let initial_lease = match authenticate(&mut client, auth).await {
            Ok(lease) => lease,
            Err(e) => {
                warn!(
                    address = %config.address,
                    name = %config.name,
                    error = %e,
                    "Vault backend could not authenticate at startup; \
                     it will retry in the background and on first use",
                );
                None
            }
        };

        let renewal = match auth {
            VaultAuthConfig::Token(_) => renewable_token_ttl(&client, &config.name).await,
            _ => Some(initial_lease),
        };

        let backend = Self {
            name: config.name.clone(),
            client: Arc::new(RwLock::new(client)),
            auth_config: auth.clone(),
            allowed_paths: config.allowed_paths.clone(),
            allowed_tags: config.allowed_tags.clone(),
            last_reauth: Mutex::new(None),
        };

        if let Some(lease) = renewal {
            backend.spawn_renewal_task(lease);
        }

        info!(address = %config.address, name = %config.name, "Vault backend initialised");
        Ok(backend)
    }

    fn spawn_renewal_task(&self, initial_lease: Option<Duration>) {
        let client = Arc::downgrade(&self.client);
        let auth = self.auth_config.clone();

        tokio::spawn(async move {
            let mut lease = initial_lease;
            loop {
                tokio::time::sleep(renewal_interval(lease)).await;

                let Some(client) = client.upgrade() else {
                    debug!("Vault backend dropped; stopping renewal task");
                    break;
                };
                match renew_or_login(&client, &auth).await {
                    Ok(new_lease) => {
                        debug!("Vault token renewed");
                        lease = new_lease;
                    }
                    Err(e) => {
                        error!("Vault token renewal failed: {e}");
                        // Drop back to the short retry cadence until renewal succeeds again.
                        lease = None;
                    }
                }
            }
        });
    }

    fn not_allowed(&self, path: String) -> SecretError {
        SecretError::PathNotAllowed {
            backend: self.name.clone(),
            path,
        }
    }

    fn assert_signing_allowed(&self, path: String) -> Result<(), SecretError> {
        match access_for_name(&self.allowed_paths, &self.allowed_tags, &path) {
            NameAccess::Allowed => Ok(()),
            NameAccess::Denied | NameAccess::NeedsTags => Err(self.not_allowed(path)),
        }
    }

    /// Whether the entry has an allowed tag. This needs read access to the entry's
    /// `metadata/` path
    async fn entry_tagged(&self, entry: &KvEntry<'_>) -> Result<bool, SecretError> {
        let metadata = self
            .with_reauth(|| async {
                let client = self.client.read().await;
                vaultrs::kv2::read_metadata(&*client, entry.mount, entry.path).await
            })
            .await?;
        match metadata {
            Ok(metadata) => Ok(metadata
                .custom_metadata
                .is_some_and(|tags| tags_allowed(&self.allowed_tags, &tags))),
            // A missing entry is reported as not allowed. Otherwise the error would
            // reveal which names exist
            Err(ClientError::APIError { code: 404, .. }) => Ok(false),
            Err(e) => Err(SecretError::Backend(format!(
                "KV v2 metadata {}/{}: {e}",
                entry.mount, entry.path
            ))),
        }
    }

    async fn read_kv(&self, entry: &KvEntry<'_>) -> Result<SecretDataMap, ClientError> {
        let client = self.client.read().await;
        vaultrs::kv2::read::<SecretDataMap>(&*client, entry.mount, entry.path).await
    }

    /// Retries a denied request once after a new login
    async fn with_reauth<T, F>(
        &self,
        request: impl Fn() -> F,
    ) -> Result<Result<T, ClientError>, SecretError>
    where
        F: Future<Output = Result<T, ClientError>>,
    {
        match request().await {
            Err(ClientError::APIError { code: 403, .. }) if self.reauthenticate().await? => {
                Ok(request().await)
            }
            other => Ok(other),
        }
    }

    /// Re-logs in after a denied read, at most once per [`REAUTH_MIN_INTERVAL`].
    /// Returns `false` when the window has not elapsed.
    async fn reauthenticate(&self) -> Result<bool, SecretError> {
        // A static token can't be replaced by logging in again.
        if matches!(self.auth_config, VaultAuthConfig::Token(_)) {
            return Ok(false);
        }
        {
            let mut last = self.last_reauth.lock().await;
            if last.is_some_and(|at| at.elapsed() < REAUTH_MIN_INTERVAL) {
                return Ok(false);
            }
            *last = Some(Instant::now());
        }
        warn!("Vault request was denied, re-authenticating");
        let mut client = self.client.write().await;
        authenticate(&mut client, &self.auth_config).await?;
        Ok(true)
    }

    /// Signs an SSH user certificate with the SSH secrets engine at `mount` and
    /// returns it in OpenSSH wire format
    pub async fn sign_ssh_key(
        &self,
        mount: &str,
        role: &str,
        request: SshCertificateRequest<'_>,
    ) -> Result<String, SecretError> {
        validate_path_segment(mount)?;
        validate_path_segment(role)?;
        self.assert_signing_allowed(format!("{mount}/sign/{role}"))?;

        self.with_reauth(|| self.sign_once(mount, role, request))
            .await?
            .map(|r| r.signed_key)
            .map_err(sign_error)
    }

    async fn sign_once(
        &self,
        mount: &str,
        role: &str,
        request: SshCertificateRequest<'_>,
    ) -> Result<SignSSHKeyResponse, ClientError> {
        let mut opts = SignSSHKeyRequest::builder();
        opts.cert_type("user")
            .valid_principals(request.principal())
            .key_id(request.key_id())
            .ttl(CERTIFICATE_TTL);
        let client = self.client.read().await;
        vaultrs::ssh::ca::sign(&*client, mount, role, request.public_key(), Some(&mut opts)).await
    }

    /// A token lookup proves the server is reachable and unsealed and that
    /// the credentials this backend resolves with are still accepted, which
    /// the unauthenticated `sys/health` cannot.
    pub async fn health(&self) -> Result<Health, SecretError> {
        let client = self.client.read().await;
        vaultrs::token::lookup_self(&*client)
            .await
            .map(|_| Health::Healthy)
            .map_err(|e| SecretError::Backend(format!("token check: {e}")))
    }
}

#[async_trait]
impl SecretResolver for VaultBackend {
    async fn resolve(&self, reference: &SecretRef) -> Result<Secret<String>, SecretError> {
        let entry = KvEntry::of(reference)?;
        let data = self.read_entry(reference, &entry).await?;
        data.get(entry.field)
            .map(field_value)
            .ok_or_else(|| SecretError::NotFound {
                path: reference.path.clone(),
            })
    }
}

impl VaultBackend {
    /// Reads a KV entry if the filters allow it
    async fn read_entry(
        &self,
        reference: &SecretRef,
        entry: &KvEntry<'_>,
    ) -> Result<SecretDataMap, SecretError> {
        match access_for_name(&self.allowed_paths, &self.allowed_tags, &reference.path) {
            NameAccess::Allowed => {}
            NameAccess::Denied => return Err(self.not_allowed(reference.path.clone())),
            NameAccess::NeedsTags => {
                if !self.entry_tagged(entry).await? {
                    return Err(self.not_allowed(reference.path.clone()));
                }
            }
        }

        self.with_reauth(|| self.read_kv(entry))
            .await?
            .map_err(|e| read_error(reference, e))
    }

    /// The top-level keys of the KV entry `mount/path`
    pub async fn fields(&self, path: &str) -> Result<Vec<String>, SecretError> {
        let reference: SecretRef = format!("secret://{}/{path}", self.name).parse()?;
        let entry = KvEntry::of_path(&reference)?;
        let mut keys: Vec<String> = self
            .read_entry(&reference, &entry)
            .await?
            .into_keys()
            .collect();
        keys.sort();
        Ok(keys)
    }

    /// Lists the KV v2 entries and SSH signing roles. This needs permission to list
    /// mounts, which resolving does not. Mounts and folders that may not be listed
    /// are skipped. Tags take one request each and are only read if a filter needs
    /// them
    pub async fn list(&self, scope: ListScope) -> Result<Listing, SecretError> {
        self.list_within(scope, LIST_DEADLINE).await
    }

    async fn list_within(
        &self,
        scope: ListScope,
        deadline: Duration,
    ) -> Result<Listing, SecretError> {
        let mut listing = Listing::new(scope);
        let outcome = tokio::time::timeout(deadline, self.list_all(&mut listing)).await;
        listing.finish(outcome)
    }

    async fn list_all(&self, listing: &mut Listing) -> Result<(), SecretError> {
        let mounts = self
            .with_reauth(|| async {
                let client = self.client.read().await;
                vaultrs::sys::mount::list(&*client).await
            })
            .await?
            .map_err(|e| SecretError::Backend(format!("list mounts: {e}")))?;
        let mut mounts: Vec<_> = mounts.into_iter().collect();
        // SSH mounts take one request each. KV trees may use up all the remaining
        // requests
        mounts.sort_by(|(a, a_info), (b, b_info)| {
            (a_info.mount_type != "ssh", a).cmp(&(b_info.mount_type != "ssh", b))
        });

        let mut requests = MAX_LIST_REQUESTS;
        for (mount, info) in mounts {
            let mount = mount.trim_end_matches('/');
            let kv2 = info
                .options
                .as_ref()
                .and_then(|o| o.get("version"))
                .is_some_and(|v| v == "2");
            match info.mount_type.as_str() {
                "kv" if kv2 => self.list_kv(mount, listing, &mut requests).await?,
                "ssh" => self.list_roles(mount, listing, &mut requests).await?,
                _ => {}
            }
        }
        Ok(())
    }

    async fn list_kv(
        &self,
        mount: &str,
        listing: &mut Listing,
        requests: &mut usize,
    ) -> Result<(), SecretError> {
        let mut folders = vec![(String::new(), 0)];
        while let Some((folder, depth)) = folders.pop() {
            if !spend(requests, listing) {
                return Ok(());
            }
            let keys = {
                let client = self.client.read().await;
                vaultrs::kv2::list(&*client, mount, &folder).await
            };
            let keys = match keys {
                Ok(keys) => keys,
                Err(ClientError::APIError { code: 404, .. }) => continue,
                Err(ClientError::APIError { code: 403, .. }) => {
                    listing.skipped.push(format!("{mount}/{folder}"));
                    continue;
                }
                Err(e) => {
                    return Err(SecretError::Backend(format!(
                        "KV v2 list {mount}/{folder}: {e}"
                    )));
                }
            };
            let mut entries = vec![];
            for key in keys {
                let path = format!("{folder}{key}");
                if key.ends_with('/') {
                    if depth < MAX_LIST_DEPTH {
                        folders.push((path, depth + 1));
                    }
                    continue;
                }
                let name = format!("{mount}/{path}");
                let needs_tags = access_for_name(&self.allowed_paths, &self.allowed_tags, &name)
                    == NameAccess::NeedsTags;
                if needs_tags && !spend(requests, listing) {
                    break;
                }
                entries.push((name, path, needs_tags));
            }
            let mut items = stream::iter(entries)
                .map(|(name, path, needs_tags)| async move {
                    let tags = if needs_tags {
                        self.tags_of(mount, &path).await
                    } else {
                        Default::default()
                    };
                    BackendItem {
                        allowed: item_allowed(
                            &self.allowed_paths,
                            &self.allowed_tags,
                            &name,
                            &tags,
                        ),
                        name,
                        kind: ItemKind::Secret,
                        tags,
                        enabled: true,
                    }
                })
                .buffered(PARALLEL_TAG_READS);
            while let Some(item) = items.next().await {
                if !listing.push(item) {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// Entries with unreadable metadata are treated as untagged
    async fn tags_of(&self, mount: &str, path: &str) -> HashMap<String, String> {
        let client = self.client.read().await;
        vaultrs::kv2::read_metadata(&*client, mount, path)
            .await
            .ok()
            .and_then(|m| m.custom_metadata)
            .unwrap_or_default()
    }

    async fn list_roles(
        &self,
        mount: &str,
        listing: &mut Listing,
        requests: &mut usize,
    ) -> Result<(), SecretError> {
        if !spend(requests, listing) {
            return Ok(());
        }
        let roles = {
            let client = self.client.read().await;
            vaultrs::ssh::role::list(&*client, mount).await
        };
        let roles = match roles {
            Ok(roles) => roles.keys,
            Err(ClientError::APIError { code: 404, .. }) => return Ok(()),
            Err(ClientError::APIError { code: 403, .. }) => {
                listing.skipped.push(format!("{mount}/roles"));
                return Ok(());
            }
            Err(e) => return Err(SecretError::Backend(format!("SSH roles of {mount}: {e}"))),
        };
        for role in roles {
            let name = format!("{mount}/sign/{role}");
            let item = BackendItem {
                // Roles have no tags and can only be allowed by a path prefix
                allowed: access_for_name(&self.allowed_paths, &self.allowed_tags, &name)
                    == NameAccess::Allowed,
                name,
                kind: ItemKind::SshRole,
                tags: Default::default(),
                // Signing rejects role names that fail this check
                enabled: validate_path_segment(&role).is_ok(),
            };
            if !listing.push(item) {
                break;
            }
        }
        Ok(())
    }
}

/// Uses up one of the remaining requests. If there are none, marks the listing as
/// truncated and returns `false`
fn spend(requests: &mut usize, listing: &mut Listing) -> bool {
    match requests.checked_sub(1) {
        Some(left) => {
            *requests = left;
            true
        }
        None => {
            listing.truncated = true;
            false
        }
    }
}

/// A `mount/path#field` reference into a KV v2 engine
struct KvEntry<'a> {
    mount: &'a str,
    /// The entry within the mount, without the `data/` segment
    path: &'a str,
    field: &'a str,
}

impl<'a> KvEntry<'a> {
    fn of(reference: &'a SecretRef) -> Result<Self, SecretError> {
        let field = reference
            .field
            .as_deref()
            .ok_or_else(|| SecretError::InvalidRef(reference.to_string()))?;
        Ok(Self {
            field,
            ..Self::of_path(reference)?
        })
    }

    /// Parses a reference without a field and leaves `field` empty
    fn of_path(reference: &'a SecretRef) -> Result<Self, SecretError> {
        let (mount, path) = reference
            .path
            .split_once('/')
            .ok_or_else(|| SecretError::InvalidRef(reference.to_string()))?;
        Ok(Self {
            mount,
            path,
            field: "",
        })
    }
}

fn read_error(reference: &SecretRef, error: ClientError) -> SecretError {
    match error {
        ClientError::APIError { code: 404, .. } => SecretError::NotFound {
            path: reference.path.clone(),
        },
        other => SecretError::Backend(format!("KV v2 read {}: {other}", reference.path)),
    }
}

/// A mount or role is interpolated into the request path, so it has to be a
/// single segment.
fn validate_path_segment(name: &str) -> Result<(), SecretError> {
    if !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        Ok(())
    } else {
        Err(SecretError::InvalidSshSigningRequest(format!(
            "mount or role {name:?}"
        )))
    }
}

fn sign_error(error: ClientError) -> SecretError {
    match error {
        ClientError::APIError { code, errors } => SecretError::SshSigning {
            status: code,
            message: errors.join("; "),
        },
        other => SecretError::Backend(format!("SSH sign: {other}")),
    }
}

fn renewal_interval(lease: Option<Duration>) -> Duration {
    const MIN: Duration = Duration::from_secs(5);
    const FALLBACK: Duration = Duration::from_secs(60);
    match lease {
        Some(l) if !l.is_zero() => l.mul_f64(0.75).max(MIN),
        _ => FALLBACK,
    }
}

/// The TTL to renew a static token at, or `None` when it can't be renewed (a
/// root or non-renewable token) or can't be inspected right now.
async fn renewable_token_ttl(client: &VaultClient, name: &str) -> Option<Option<Duration>> {
    match vaultrs::token::lookup_self(client).await {
        Ok(token) if token.renewable == Some(true) && token.ttl > 0 => {
            Some(Some(Duration::from_secs(token.ttl)))
        }
        Ok(_) => {
            debug!(name, "Vault token is not renewable; skipping renewal");
            None
        }
        Err(e) => {
            warn!(name, error = %e, "Could not inspect the Vault token; it will not be renewed");
            None
        }
    }
}

/// Extends the current token's lease; a token that can't be renewed is
/// replaced by logging in again, which static tokens can't do.
async fn renew_or_login(
    client: &RwLock<VaultClient>,
    auth: &VaultAuthConfig,
) -> Result<Option<Duration>, SecretError> {
    let renewed = {
        let client = client.read().await;
        vaultrs::token::renew_self(&*client, None).await
    };
    match renewed {
        Ok(info) => Ok(Some(Duration::from_secs(info.lease_duration))),
        Err(e) if matches!(auth, VaultAuthConfig::Token(_)) => {
            Err(SecretError::Backend(format!("token renewal: {e}")))
        }
        Err(e) => {
            debug!("Vault token renewal failed ({e}); logging in again");
            let mut client = client.write().await;
            authenticate(&mut client, auth).await
        }
    }
}

fn reveal(stored: &StoredSecret) -> Result<Secret<String>, SecretError> {
    stored
        .reveal()
        .map_err(|e| SecretError::Backend(format!("decrypt stored credential: {e}")))
}

// vaultrs panics on a token that is not a valid header value.
fn use_token(client: &mut VaultClient, token: &str) -> Result<(), SecretError> {
    let token = token.trim();
    if !token.chars().all(|c| c.is_ascii_graphic()) {
        return Err(SecretError::Backend(
            "the Vault token contains characters a header can't carry".into(),
        ));
    }
    client.set_token(token);
    Ok(())
}

async fn authenticate(
    client: &mut VaultClient,
    auth: &VaultAuthConfig,
) -> Result<Option<Duration>, SecretError> {
    match auth {
        VaultAuthConfig::Token(VaultTokenAuth { token }) => {
            use_token(client, reveal(token)?.expose_secret())?;
            Ok(None)
        }
        VaultAuthConfig::AppRole(VaultAppRoleAuth {
            role_id,
            secret_id,
            mount,
        }) => {
            let info = vaultrs::auth::approle::login(
                client,
                mount.as_deref().unwrap_or("approle"),
                role_id.trim(),
                reveal(secret_id)?.expose_secret().trim(),
            )
            .await
            .map_err(|e| SecretError::Backend(format!("AppRole login: {e}")))?;

            use_token(client, &info.client_token)?;
            Ok(Some(Duration::from_secs(info.lease_duration)))
        }
        VaultAuthConfig::Kubernetes(VaultKubernetesAuth { role, mount }) => {
            let jwt = tokio::fs::read_to_string(KUBERNETES_JWT_PATH)
                .await
                .map_err(|e| {
                    SecretError::Backend(format!("read JWT from {KUBERNETES_JWT_PATH}: {e}"))
                })?;

            let info = vaultrs::auth::kubernetes::login(
                client,
                mount.as_deref().unwrap_or("kubernetes"),
                role,
                jwt.trim(),
            )
            .await
            .map_err(|e| SecretError::Backend(format!("Kubernetes login: {e}")))?;

            use_token(client, &info.client_token)?;
            Ok(Some(Duration::from_secs(info.lease_duration)))
        }
    }
}

#[cfg(test)]
mod tests {
    use warpgate_common::SecretBackendConnection;

    use super::*;

    fn reference(kv_path: &str) -> SecretRef {
        format!("secret://b/{kv_path}#f").parse().unwrap()
    }

    #[test]
    fn renewal_interval_renews_before_expiry() {
        assert_eq!(
            renewal_interval(Some(Duration::from_secs(3600))),
            Duration::from_secs(2700)
        );
        assert!(renewal_interval(Some(Duration::from_secs(2))) < Duration::from_secs(60));
        assert_eq!(renewal_interval(None), Duration::from_secs(60));
        assert_eq!(
            renewal_interval(Some(Duration::ZERO)),
            Duration::from_secs(60)
        );
    }

    #[test]
    fn kv_entry_needs_a_mount_and_a_field() {
        let r = reference("kv/prod/app");
        let entry = KvEntry::of(&r).unwrap();
        assert_eq!(
            (entry.mount, entry.path, entry.field),
            ("kv", "prod/app", "f")
        );
        for raw in ["secret://b/kv/app", "secret://b/app#f"] {
            let r: SecretRef = raw.parse().unwrap();
            assert!(
                matches!(KvEntry::of(&r), Err(SecretError::InvalidRef(_))),
                "{raw}"
            );
        }
    }

    #[test]
    fn read_errors_map_404_to_not_found() {
        let not_found = read_error(
            &reference("secret/app"),
            ClientError::APIError {
                code: 404,
                errors: vec![],
            },
        );
        assert!(matches!(not_found, SecretError::NotFound { path } if path == "secret/app"));
        let other = read_error(
            &reference("secret/app"),
            ClientError::APIError {
                code: 500,
                errors: vec![],
            },
        );
        assert!(matches!(other, SecretError::Backend(_)));
    }

    #[test]
    fn sign_errors_keep_the_status_and_message() {
        let refused = sign_error(ClientError::APIError {
            code: 400,
            errors: vec!["root is not a valid value for valid_principals".into()],
        });
        assert!(matches!(
            refused,
            SecretError::SshSigning { status: 400, ref message } if message.contains("valid_principals")
        ));
        assert!(matches!(
            sign_error(ClientError::APIError {
                code: 500,
                errors: vec![],
            }),
            SecretError::SshSigning { status: 500, .. }
        ));
    }

    /// Every folder contains three more folders. Returns the address and a counter
    /// of LIST requests
    async fn endless_tree(stall: bool) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::Ordering;

        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let lists = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = lists.clone();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let counter = counter.clone();
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut buf = [0; 1024];
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        match socket.read(&mut buf).await {
                            Ok(n) if n > 0 => head.extend_from_slice(&buf[..n]),
                            _ => return,
                        }
                    }
                    if head.starts_with(b"LIST ") {
                        counter.fetch_add(1, Ordering::SeqCst);
                    }
                    // Only the login gets an answer
                    if stall && !head.starts_with(b"GET /v1/auth/token/lookup-self") {
                        std::future::pending::<()>().await;
                    }
                    let body = r#"{"request_id":"r","lease_id":"","renewable":false,"lease_duration":0,"data":{"keys":["a/","b/","c/"]},"wrap_info":null,"warnings":null,"auth":null}"#;
                    let _ = socket
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        (address, lists)
    }

    async fn backend_at(address: String) -> VaultBackend {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let auth = VaultAuthConfig::Token(VaultTokenAuth {
            token: StoredSecret::new(Secret::new("t".into())),
        });
        let config = SecretBackendConfig {
            name: "v".into(),
            address,
            namespace: None,
            connection: SecretBackendConnection::Vault(auth.clone()),
            tls_skip_verify: false,
            allowed_paths: vec![],
            allowed_tags: vec![],
        };
        VaultBackend::new(&config, &auth, TlsCryptoLevel::Normal)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_listing_that_never_finishes_is_given_up_on() {
        let (address, _) = endless_tree(true).await;
        let backend = backend_at(address).await;
        let started = Instant::now();
        let result = backend
            .list_within(ListScope::All, Duration::from_millis(200))
            .await;
        assert!(matches!(result, Err(SecretError::Backend(m)) if m.contains("in time")));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn a_wide_tree_is_cut_short_after_the_request_cap() {
        let (address, lists) = endless_tree(false).await;
        let backend = backend_at(address).await;
        let mut listing = Listing::new(ListScope::All);
        let mut requests = MAX_LIST_REQUESTS;
        backend
            .list_kv("secret", &mut listing, &mut requests)
            .await
            .unwrap();
        assert!(listing.truncated);
        assert_eq!(
            lists.load(std::sync::atomic::Ordering::SeqCst),
            MAX_LIST_REQUESTS
        );
    }

    #[test]
    fn a_spent_budget_marks_the_listing_cut_short() {
        let mut listing = Listing::new(ListScope::All);
        let mut requests = 2;
        assert!(spend(&mut requests, &mut listing) && spend(&mut requests, &mut listing));
        assert!(!listing.truncated);
        assert!(!spend(&mut requests, &mut listing));
        assert!(listing.truncated);
    }

    #[tokio::test]
    async fn static_token_is_trimmed_and_must_fit_a_header() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut builder = VaultClientSettingsBuilder::default();
        builder.address("https://vault.invalid").token("");
        let mut client = VaultClient::new(builder.build().unwrap()).unwrap();
        let token = |value: &str| {
            VaultAuthConfig::Token(VaultTokenAuth {
                token: StoredSecret::new(Secret::new(value.into())),
            })
        };

        let pasted = authenticate(&mut client, &token("hvs.abc\n")).await;
        assert!(pasted.is_ok());
        assert_eq!(client.settings.token, "hvs.abc");
        let broken = authenticate(&mut client, &token("hvs.a\nbc")).await;
        assert!(broken.is_err());
    }

    #[test]
    fn mounts_and_roles_are_single_path_segments() {
        assert!(validate_path_segment("ssh-client_signer1").is_ok());
        for bad in ["", "a/b", "../x", "a b"] {
            assert!(validate_path_segment(bad).is_err(), "{bad:?}");
        }
    }
}
