use sea_orm::entity::prelude::*;
use uuid::Uuid;
use warpgate_common::{BackendType, SecretBackendConfig, VaultAuthConfig};

/// A Vault / OpenBao server or an Azure Key Vault that `secret://`
/// references resolve against.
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
    pub auth: VaultAuthConfig,
    pub tls_skip_verify: bool,
    /// One path prefix per line (`mount/path`, `mount/sign/role` for SSH
    /// signing, a secret name for Azure Key Vault); empty allows every path.
    #[sea_orm(column_type = "Text")]
    pub allowed_paths: String,
    /// One tag filter per line (`key=value`, or `key` for any value) that
    /// also admits an item; see `warpgate_common::secrets::tags_allowed`.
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

    pub fn config(&self) -> SecretBackendConfig {
        SecretBackendConfig {
            name: self.name.clone(),
            address: self.address.clone(),
            namespace: self.namespace.clone(),
            auth: self.auth.clone(),
            tls_skip_verify: self.tls_skip_verify,
            allowed_paths: self.allowed_paths(),
            allowed_tags: self.allowed_tags(),
        }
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
