use std::collections::HashSet;

use sea_orm::{ActiveModelTrait, ConnectionTrait, Schema, Set};
use sea_orm_migration::prelude::*;
use uuid::Uuid;
use warpgate_common::SsoProviderConfig;
use warpgate_db_entities::Parameters::get_config_migration_values;

pub mod sso_provider {
    use sea_orm::entity::prelude::*;
    use uuid::Uuid;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "sso_providers")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: Uuid,
        #[sea_orm(unique)]
        pub name: String,
        #[sea_orm(column_type = "Json")]
        pub config: serde_json::Value,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

#[derive(DeriveMigrationName)]
pub struct Migration;

/// Copies the config file's providers into the table. A login used the first
/// provider with a given name, and later duplicates are dropped. Secrets are
/// stored as they are. The startup encryption pass encrypts them
async fn import<C: ConnectionTrait>(db: &C, providers: &[SsoProviderConfig]) -> Result<(), DbErr> {
    let mut seen = HashSet::new();
    for provider in providers {
        if !seen.insert(&provider.name) {
            continue;
        }
        sso_provider::ActiveModel {
            id: Set(Uuid::new_v4()),
            name: Set(provider.name.clone()),
            config: Set(serde_json::to_value(provider)
                .map_err(|e| DbErr::Custom(format!("SSO provider `{}`: {e}", provider.name)))?),
        }
        .insert(db)
        .await?;
    }
    Ok(())
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let schema = Schema::new(manager.get_database_backend());
        manager
            .create_table(schema.create_table_from_entity(sso_provider::Entity))
            .await?;
        import(
            manager.get_connection(),
            &get_config_migration_values().sso_providers,
        )
        .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(sso_provider::Entity).to_owned())
            .await
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::{Database, EntityTrait, QueryOrder};
    use sea_orm_migration::MigratorTrait;
    use serde_json::json;
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};

    use super::{import, sso_provider};
    use crate::Migrator;

    #[tokio::test]
    async fn imports_each_name_once() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        crate::migrate_up_to(&db, "m00114_sso_providers").await;
        Migrator::up(&db, Some(1)).await.unwrap();

        let provider = |name: &str, client_id: &str| {
            serde_json::from_value(json!({
                "name": name,
                "provider": {
                    "type": "google", "client_id": client_id, "client_secret": "s3cret",
                    "service_account_key": "pem",
                },
            }))
            .unwrap()
        };
        import(
            &db,
            &[
                provider("a", "first"),
                provider("b", "other"),
                provider("a", "second"),
            ],
        )
        .await
        .unwrap();

        let rows = sso_provider::Entity::find()
            .order_by_asc(sso_provider::Column::Name)
            .all(&db)
            .await
            .unwrap();
        assert_eq!(rows.len(), 2);
        let a = &rows[0];
        assert_eq!(a.config["provider"]["client_id"], "first");
        assert_eq!(a.config["provider"]["client_secret"], "s3cret");
    }
}
