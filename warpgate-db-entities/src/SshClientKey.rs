use sea_orm::entity::prelude::*;
use sea_orm::{ColumnTrait, QueryFilter, QueryOrder};
use warpgate_common::{MaybeSecretRef, ProviderId, SshClientKeyId, natural_cmp};

/// An SSH private key Warpgate uses to authenticate against targets.
/// The secret key is intentionally not serializable — API responses use
/// their own DTO exposing only the public part.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "ssh_client_keys")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: SshClientKeyId,
    pub label: String,
    /// OpenSSH private key, or PKCS#8 PEM (legacy rows), encrypted at rest. Or a reference to a
    /// secret backend
    #[sea_orm(column_type = "Text")]
    pub secret_key: MaybeSecretRef,
    /// OpenSSH `<algo> <base64>` form, used for display and de-duplication, or PKCS#8 (legacy rows)
    #[sea_orm(column_type = "Text")]
    pub public_key: String,
    pub is_default: bool,
    pub provider: Option<ProviderId>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

impl Entity {
    /// All keys for display, with defaults first and labels in natural order.
    pub async fn list_for_display(db: &DatabaseConnection) -> Result<Vec<Model>, DbErr> {
        let mut keys = Self::find().all(db).await?;
        keys.sort_by(|a, b| {
            b.is_default
                .cmp(&a.is_default)
                .then_with(|| natural_cmp(&a.label, &b.label))
        });
        Ok(keys)
    }

    /// Key offer order for targets when there are no default keys.
    pub fn find_ordered() -> Select<Self> {
        Self::find()
            .order_by_desc(Column::IsDefault)
            .order_by_asc(Column::Label)
    }

    /// The default-flagged keys, ordered by label — offered to a target that
    /// authenticates without a specific key selected.
    pub fn find_default() -> Select<Self> {
        Self::find()
            .filter(Column::IsDefault.eq(true))
            .order_by_asc(Column::Label)
    }
}
