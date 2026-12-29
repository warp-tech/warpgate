use sea_orm::entity::prelude::*;
use uuid::Uuid;
use warpgate_common::{BackendType, SecretBackendAuth, SecretBackendConfig, SecretError};

/// A Vault / OpenBao server or an Azure Key Vault that resolves `secret://`
/// references
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "secret_backends")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    /// The `backend` segment of references; see `validate_backend_name`.
    #[sea_orm(unique)]
    pub name: String,
    pub backend_type: BackendType,
    #[sea_orm(column_type = "Text")]
    pub address: String,
    pub namespace: Option<String>,
    #[sea_orm(column_type = "Json")]
    pub auth: SecretBackendAuth,
    pub tls_skip_verify: bool,
    /// One path prefix per line: `mount/path`, `mount/sign/role` for SSH signing,
    /// or an exact name for Azure Key Vault. Empty allows every path
    #[sea_orm(column_type = "Text")]
    pub allowed_paths: String,
    /// One tag filter per line, `key=value` or `key` for any value
    #[sea_orm(column_type = "Text")]
    pub allowed_tags: String,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

impl Model {
    pub fn allowed_paths(&self) -> Vec<String> {
        lines(&self.allowed_paths)
    }

    pub fn allowed_tags(&self) -> Vec<String> {
        lines(&self.allowed_tags)
    }

    /// Whether the filters refuse every SSH certificate. Vault and OpenBao signing
    /// roles have no tags and can only be allowed by a path prefix
    pub fn refuses_signing(&self) -> bool {
        self.backend_type != BackendType::AzureKeyVault
            && self.allowed_paths().is_empty()
            && !self.allowed_tags().is_empty()
    }

    pub fn config(&self) -> Result<SecretBackendConfig, SecretError> {
        let connection = self.auth.connection(self.backend_type).ok_or_else(|| {
            SecretError::Backend(format!(
                "{} sign-in does not apply to this type of backend",
                self.auth.method()
            ))
        })?;
        Ok(SecretBackendConfig {
            name: self.name.clone(),
            address: self.address.clone(),
            namespace: self.namespace.clone(),
            connection,
            tls_skip_verify: self.tls_skip_verify,
            allowed_paths: self.allowed_paths(),
            allowed_tags: self.allowed_tags(),
        })
    }
}

fn lines(value: &str) -> Vec<String> {
    value
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect()
}
