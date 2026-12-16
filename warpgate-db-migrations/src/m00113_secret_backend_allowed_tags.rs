use sea_orm::DbBackend;
use sea_orm_migration::prelude::*;

use crate::m00089_secret_backends::secret_backend;

#[derive(DeriveMigrationName)]
pub struct Migration;

const COLUMN: &str = "allowed_tags";

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let mut column = ColumnDef::new(Alias::new(COLUMN));
        column.text().not_null();
        // MySQL refuses a default on TEXT and fills existing rows with '' anyway.
        if manager.get_database_backend() != DbBackend::MySql {
            column.default("");
        }
        manager
            .alter_table(
                Table::alter()
                    .table(secret_backend::Entity)
                    .add_column(column)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(secret_backend::Entity)
                    .drop_column(Alias::new(COLUMN))
                    .to_owned(),
            )
            .await
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::{ConnectionTrait, Database, Statement};
    use sea_orm_migration::MigratorTrait;

    use crate::Migrator;

    #[tokio::test]
    async fn existing_backends_get_no_tag_filter() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        crate::migrate_up_to(&db, "m00113_secret_backend_allowed_tags").await;
        db.execute_raw(Statement::from_string(
            db.get_database_backend(),
            "INSERT INTO secret_backends
                 (id, name, backend_type, address, auth, tls_skip_verify, allowed_paths)
             VALUES ('00000000-0000-0000-0000-000000000001', 'kv', 'vault', 'https://v', '{}', 0, 'a')"
                .to_owned(),
        ))
        .await
        .unwrap();
        Migrator::up(&db, Some(1)).await.unwrap();

        let row = db
            .query_one_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT allowed_paths, allowed_tags FROM secret_backends".to_owned(),
            ))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get::<String>("", "allowed_paths").unwrap(), "a");
        assert_eq!(row.try_get::<String>("", "allowed_tags").unwrap(), "");
    }
}
