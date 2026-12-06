use sea_orm::Schema;
use sea_orm_migration::prelude::*;

// Freeze the schema here so later entity changes cannot rewrite this migration.
mod audit_webhook {
    use sea_orm::entity::prelude::*;
    use uuid::Uuid;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "audit_webhooks")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: Uuid,
        #[sea_orm(column_type = "Text")]
        pub url: String,
        #[sea_orm(column_type = "Text", nullable)]
        pub secret: Option<String>,
        pub enabled: bool,
        #[sea_orm(column_type = "Json")]
        pub events: serde_json::Value,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let schema = Schema::new(manager.get_database_backend());
        manager
            .create_table(schema.create_table_from_entity(audit_webhook::Entity))
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(audit_webhook::Entity).to_owned())
            .await
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::{ActiveModelTrait, ConnectionTrait, Database, EntityTrait, Set, Statement};
    use uuid::Uuid;
    use warpgate_db_entities::AuditWebhook::{ActiveModel, Entity, EventTypes};

    use super::*;

    #[tokio::test]
    async fn audit_webhook_migration_lifecycle() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        let manager = SchemaManager::new(&db);
        for up in [true, false, true] {
            if up {
                Migration.up(&manager).await.unwrap();
            } else {
                Migration.down(&manager).await.unwrap();
            }
            let table = db
                .query_one_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'audit_webhooks'",
                ))
                .await
                .unwrap();
            assert_eq!(table.is_some(), up);
            if !up {
                continue;
            }
            assert!(Entity::find().all(&db).await.unwrap().is_empty());
            for secret in [Some(" original secret\n"), None] {
                let model = ActiveModel {
                    id: Set(Uuid::new_v4()),
                    url: Set("https://example.com/audit?token=private%2Fvalue".into()),
                    secret: Set(secret.map(str::to_owned)),
                    enabled: Set(secret.is_some()),
                    events: Set(EventTypes(vec!["UserAuthenticated1".into()])),
                }
                .insert(&db)
                .await
                .unwrap();
                assert_eq!(
                    Entity::find_by_id(model.id).one(&db).await.unwrap(),
                    Some(model)
                );
            }
        }
    }
}
