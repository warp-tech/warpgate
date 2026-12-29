use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter};
use warpgate_azure::KeyVaultBackend;
use warpgate_common::{
    Health, ItemDetails, ListScope, Listing, PostQuantumService, Secret, SecretBackendConfig,
    SecretBackendConnection, SecretError, SecretRef, SecretResolver, SshCertificateRequest,
};
use warpgate_common_cache::Cache;
use warpgate_db_entities::{Parameters, SecretBackend};
use warpgate_secrets_vault::VaultBackend;
use warpgate_tls::TlsCryptoLevel;

use crate::logging::AuditEvent;

enum Backend {
    Vault(VaultBackend),
    AzureKeyVault(KeyVaultBackend),
}

impl Backend {
    async fn new(
        config: &SecretBackendConfig,
        crypto_level: TlsCryptoLevel,
    ) -> Result<Self, SecretError> {
        Ok(match &config.connection {
            SecretBackendConnection::Vault(auth) => {
                Self::Vault(VaultBackend::new(config, auth, crypto_level).await?)
            }
            SecretBackendConnection::AzureKeyVault(credentials) => {
                Self::AzureKeyVault(KeyVaultBackend::new(config, credentials, crypto_level)?)
            }
        })
    }

    async fn list(&self, scope: ListScope) -> Result<Listing, SecretError> {
        match self {
            Self::Vault(b) => b.list(scope).await,
            Self::AzureKeyVault(b) => b.list(scope).await,
        }
    }

    /// `version` is ignored for Vault
    async fn details(
        &self,
        name: &str,
        version: Option<&str>,
        with_fields: bool,
    ) -> Result<ItemDetails, SecretError> {
        match self {
            Self::Vault(b) => Ok(ItemDetails {
                versions: vec![],
                fields: if with_fields {
                    b.fields(name).await?
                } else {
                    vec![]
                },
            }),
            Self::AzureKeyVault(b) => b.details(name, version, with_fields).await,
        }
    }

    async fn health(&self) -> Result<Health, SecretError> {
        match self {
            Self::Vault(b) => b.health().await,
            Self::AzureKeyVault(b) => b.health().await,
        }
    }

    async fn resolve(&self, reference: &SecretRef) -> Result<Secret<String>, SecretError> {
        match self {
            Self::Vault(b) => b.resolve(reference).await,
            Self::AzureKeyVault(b) => b.resolve(reference).await,
        }
    }
}

fn browse_event(
    backend: &str,
    what: &str,
    draft: Option<&SecretBackend::Model>,
    success: bool,
) -> AuditEvent {
    AuditEvent::SecretBackendBrowsed {
        backend: backend.to_owned(),
        what: what.to_owned(),
        address: draft.map(|c| c.address.clone()),
        auth: draft.map(|c| c.auth.method().to_owned()),
        success,
    }
}

fn audit_browse(backend: &str, what: &str, success: bool) {
    browse_event(backend, what, None, success).emit();
}

/// Resolves references against the backends stored in the database.
pub struct SecretBackendRegistry {
    db: DatabaseConnection,
    // Key = backend name
    clients: Cache<String, (SecretBackend::Model, TlsCryptoLevel), Arc<Backend>>,
}

impl SecretBackendRegistry {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            db,
            clients: Cache::new(Duration::MAX),
        }
    }

    async fn get(&self, name: &str) -> Result<Arc<Backend>, SecretError> {
        let row = SecretBackend::Entity::find()
            .filter(SecretBackend::Column::Name.eq(name))
            .one(&self.db)
            .await
            .map_err(|e| SecretError::Backend(e.to_string()))?
            .ok_or_else(|| SecretError::BackendNotConfigured {
                backend: name.to_owned(),
            })?;

        let crypto_level = self.crypto_level().await?;
        let config = (row, crypto_level);
        self.clients
            .get_or_build(&config.0.name, &config, || async {
                Ok(Arc::new(
                    Backend::new(&config.0.config()?, crypto_level).await?,
                ))
            })
            .await
    }

    async fn crypto_level(&self) -> Result<TlsCryptoLevel, SecretError> {
        Ok(Parameters::Entity::post_quantum_policy(&self.db)
            .await
            .map_err(|e| SecretError::Backend(e.to_string()))?
            .service_level(PostQuantumService::SecretBackends))
    }

    /// Lists the items of an unsaved configuration. The client is not cached
    pub async fn preview(&self, draft: &SecretBackend::Model) -> Result<Listing, SecretError> {
        let result = async {
            Backend::new(&draft.config()?, self.crypto_level().await?)
                .await?
                .list(ListScope::All)
                .await
        }
        .await;
        browse_event(&draft.name, "preview", Some(draft), result.is_ok()).emit();
        result
    }

    /// Lists the usable items of a saved backend
    pub async fn list_of(&self, name: &str) -> Result<Listing, SecretError> {
        let result = async { self.get(name).await?.list(ListScope::Usable).await }.await;
        audit_browse(name, "list", result.is_ok());
        result
    }

    /// The versions and fields of one item in a saved backend
    pub async fn details_of(
        &self,
        name: &str,
        item: &str,
        version: Option<&str>,
        with_fields: bool,
    ) -> Result<ItemDetails, SecretError> {
        let result = async {
            self.get(name)
                .await?
                .details(item, version, with_fields)
                .await
        }
        .await;
        let version = version.map(|v| format!("/{v}")).unwrap_or_default();
        let fields = if with_fields { " with fields" } else { "" };
        audit_browse(name, &format!("{item}{version}{fields}"), result.is_ok());
        result
    }

    pub async fn health_of(&self, name: &str) -> Result<Health, SecretError> {
        self.get(name).await?.health().await
    }

    /// Signs an SSH public key with the SSH secrets engine of `backend`,
    /// returning the certificate in OpenSSH wire format.
    pub async fn sign_ssh_key(
        &self,
        backend: &str,
        mount: &str,
        role: &str,
        public_key: &str,
        principal: &str,
        key_id: &str,
    ) -> Result<String, SecretError> {
        let result = async {
            let request = SshCertificateRequest::new(public_key, principal, key_id)?;
            match &*self.get(backend).await? {
                Backend::Vault(backend) => backend.sign_ssh_key(mount, role, request).await,
                Backend::AzureKeyVault(backend) => backend.sign_ssh_key(role, request).await,
            }
        }
        .await;

        AuditEvent::SshCertificateIssued {
            backend: backend.to_owned(),
            role: role.to_owned(),
            principal: principal.to_owned(),
            key_id: key_id.to_owned(),
            success: result.is_ok(),
        }
        .emit();

        result
    }
}

#[async_trait]
impl SecretResolver for SecretBackendRegistry {
    async fn resolve(&self, reference: &SecretRef) -> Result<Secret<String>, SecretError> {
        let backend = self.get(&reference.backend).await?;
        let result = backend.resolve(reference).await;

        AuditEvent::SecretResolved {
            backend: reference.backend.clone(),
            reference: reference.to_string(),
            success: result.is_ok(),
        }
        .emit();

        result
    }
}

#[cfg(test)]
mod tests {
    use warpgate_common::{BackendType, SecretBackendAuth, VaultKubernetesAuth};

    use super::*;

    #[test]
    fn a_preview_is_audited_with_where_it_connected_and_how() {
        let draft = SecretBackend::Model {
            id: Default::default(),
            backend_type: BackendType::Vault,
            name: "draft".into(),
            address: "https://vault.example".into(),
            namespace: None,
            auth: SecretBackendAuth::Kubernetes(VaultKubernetesAuth {
                role: "warpgate".into(),
                mount: None,
            }),
            tls_skip_verify: false,
            allowed_paths: String::new(),
            allowed_tags: String::new(),
        };
        assert!(matches!(
            browse_event("draft", "preview", Some(&draft), true),
            AuditEvent::SecretBackendBrowsed {
                address: Some(a), auth: Some(m), ..
            } if a == "https://vault.example" && m == "Kubernetes"
        ));
        // The address of a saved backend is already in the audit log
        assert!(matches!(
            browse_event("saved", "list", None, true),
            AuditEvent::SecretBackendBrowsed {
                address: None,
                auth: None,
                ..
            }
        ));
    }
}
