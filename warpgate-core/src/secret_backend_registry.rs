use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter};
use warpgate_common::{PostQuantumService, Secret, SecretError, SecretRef, SecretResolver};
use warpgate_common_cache::Cache;
use warpgate_db_entities::{Parameters, SecretBackend};
use warpgate_secrets_vault::VaultBackend;
use warpgate_tls::TlsCryptoLevel;

use crate::logging::AuditEvent;

/// Resolves references against the backends stored in the database.
pub struct SecretBackendRegistry {
    db: DatabaseConnection,
    // Key = backend name
    clients: Cache<String, (SecretBackend::Model, TlsCryptoLevel), Arc<VaultBackend>>,
}

impl SecretBackendRegistry {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            db,
            clients: Cache::new(Duration::MAX),
        }
    }

    async fn get(&self, name: &str) -> Result<Arc<VaultBackend>, SecretError> {
        let row = SecretBackend::Entity::find()
            .filter(SecretBackend::Column::Name.eq(name))
            .one(&self.db)
            .await
            .map_err(|e| SecretError::Backend(e.to_string()))?
            .ok_or_else(|| SecretError::BackendNotConfigured {
                backend: name.to_owned(),
            })?;

        let crypto_level = Parameters::Entity::post_quantum_policy(&self.db)
            .await
            .map_err(|e| SecretError::Backend(e.to_string()))?
            .service_level(PostQuantumService::SecretBackends);
        let config = (row, crypto_level);
        self.clients
            .get_or_build(&config.0.name, &config, || async {
                Ok(Arc::new(
                    VaultBackend::new(&config.0.config(), crypto_level).await?,
                ))
            })
            .await
    }

    pub async fn health_of(&self, name: &str) -> Result<(), SecretError> {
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
        let result = match self.get(backend).await {
            Ok(backend) => {
                backend
                    .sign_ssh_key(mount, role, public_key, principal, key_id)
                    .await
            }
            Err(e) => Err(e),
        };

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
