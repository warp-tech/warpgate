use sea_orm_migration::prelude::*;

use crate::helpers::string_default_value;

/// Key-value tags on targets, users and roles, stored as a JSON object.
#[derive(DeriveMigrationName)]
pub struct Migration;

const TABLES: [&str; 3] = ["targets", "users", "roles"];
const COLUMN: &str = "tags";

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // SQLite adds only one column per `ALTER TABLE`
        for table in TABLES {
            manager
                .alter_table(
                    Table::alter()
                        .table(Alias::new(table))
                        .add_column(
                            ColumnDef::new(Alias::new(COLUMN))
                                .json()
                                .not_null()
                                .default(string_default_value(
                                    manager.get_database_backend(),
                                    "{}",
                                )),
                        )
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in TABLES {
            manager
                .alter_table(
                    Table::alter()
                        .table(Alias::new(table))
                        .drop_column(Alias::new(COLUMN))
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::{ConnectionTrait, Database, Statement};
    use sea_orm_migration::MigratorTrait;
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};

    use super::{COLUMN, TABLES};
    use crate::Migrator;

    #[tokio::test]
    async fn existing_rows_get_empty_tags() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        crate::migrate_up_to(&db, "m00113_object_tags").await;
        for sql in [
            "INSERT INTO users (id, username, credential_policy, description, allowed_ip_ranges)
             VALUES ('00000000-0000-0000-0000-000000000001', 'u', '{}', '', 'null')",
            "INSERT INTO roles (id, name, description, is_default)
             VALUES ('00000000-0000-0000-0000-000000000002', 'r', '', 0)",
            "INSERT INTO targets (id, name, description, kind, options, ticket_requests_disabled,
                                  ticket_require_approval, require_approval)
             VALUES ('00000000-0000-0000-0000-000000000004', 't', '', 'ssh', '{}', 0, 0, 0)",
        ] {
            db.execute_unprepared(sql).await.unwrap();
        }

        Migrator::up(&db, Some(1)).await.unwrap();

        for table in TABLES {
            let row = db
                .query_one_raw(Statement::from_string(
                    db.get_database_backend(),
                    format!("SELECT {COLUMN} FROM {table}"),
                ))
                .await
                .unwrap()
                .unwrap();
            let tags: serde_json::Value = row.try_get("", COLUMN).unwrap();
            assert_eq!(tags, serde_json::json!({}), "{table}");
        }
    }
}
