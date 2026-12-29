//! Checks for resources that use secret backends. A missing backend is allowed,
//! because an admin may add it later

use sea_orm::{ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter};
use warpgate_azure::KeyVaultBackend;
use warpgate_common::{BackendType, SecretRef};
use warpgate_db_entities::SecretBackend;
use warpgate_secrets_vault::VaultBackend;

use super::ResourceError;

async fn find<C: ConnectionTrait>(
    db: &C,
    name: &str,
) -> Result<Option<SecretBackend::Model>, DbErr> {
    SecretBackend::Entity::find()
        .filter(SecretBackend::Column::Name.eq(name))
        .one(db)
        .await
}

/// The valid format of a reference depends on its backend
pub async fn check_references<C: ConnectionTrait>(
    db: &C,
    references: &[SecretRef],
) -> Result<(), ResourceError> {
    for reference in references {
        let Some(backend) = find(db, &reference.backend).await? else {
            continue;
        };
        let (result, form) = match backend.backend_type {
            BackendType::Vault | BackendType::OpenBao => (
                VaultBackend::check_reference(reference),
                "a Vault or OpenBao reference is secret://backend/mount/path#field",
            ),
            BackendType::AzureKeyVault => (
                KeyVaultBackend::check_reference(reference),
                "an Azure Key Vault reference is secret://backend/name[/version][#field]",
            ),
        };
        if result.is_err() {
            return Err(ResourceError::InvalidSecretRef(format!(
                "{reference} does not name a secret; {form}"
            )));
        }
    }
    Ok(())
}

/// Refuses a backend whose filters allow no signing role
pub async fn check_signing<C: ConnectionTrait>(db: &C, backend: &str) -> Result<(), ResourceError> {
    if find(db, backend)
        .await?
        .is_some_and(|b| b.refuses_signing())
    {
        return Err(ResourceError::InvalidSecretRef(format!(
            "secret backend '{backend}' allows items by tag only, and SSH signing roles have no tags; add an allowed path such as ssh/sign/role to it"
        )));
    }
    Ok(())
}
