use sea_orm_migration::prelude::*;

use crate::helpers::string_default_value;
use crate::m00010_parameters::parameters;

#[derive(DeriveMigrationName)]
pub struct Migration;

/// Starts out empty; `ensure_host_keys` fills it at the next startup
const KEY: &str = "ssh_host_key_mldsa44_ed25519";
const ENABLED: &str = "ssh_post_quantum_host_key_enabled";

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let backend = manager.get_database_backend();
        // SQLite adds only one column per `ALTER TABLE`
        for column in [
            ColumnDef::new(Alias::new(KEY))
                .text()
                .not_null()
                .default(string_default_value(backend, ""))
                .to_owned(),
            ColumnDef::new(Alias::new(ENABLED))
                .boolean()
                .not_null()
                .default(true)
                .to_owned(),
        ] {
            manager
                .alter_table(
                    Table::alter()
                        .table(parameters::Entity)
                        .add_column(column)
                        .to_owned(),
                )
                .await?;
        }

        // An install that has users has clients that pinned its host keys.
        // Offered a key type it prefers, such a client may stop recognising
        // the host, so the offer is left for the admin to turn on.
        let has_users = Expr::exists(
            Query::select()
                .expr(Expr::val(1))
                .from(Alias::new("users"))
                .to_owned(),
        );
        let stmt = Query::update()
            .table(parameters::Entity)
            .value(Alias::new(ENABLED), false)
            .cond_where(has_users)
            .to_owned();
        manager.get_connection().execute(&stmt).await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for column in [KEY, ENABLED] {
            manager
                .alter_table(
                    Table::alter()
                        .table(parameters::Entity)
                        .drop_column(Alias::new(column))
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use sea_orm::{ConnectionTrait, Database};
    use sea_orm_migration::prelude::*;

    use super::{ENABLED, Migration};
    use crate::m00010_parameters::parameters;

    async fn enabled_after_migrating(users: &str) -> bool {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        db.execute_unprepared(&format!(
            "CREATE TABLE parameters (id TEXT NOT NULL);
             INSERT INTO parameters VALUES ('parameters');
             CREATE TABLE users (username TEXT NOT NULL);
             {users}"
        ))
        .await
        .unwrap();

        Migration.up(&SchemaManager::new(&db)).await.unwrap();

        let select = Query::select()
            .column(Alias::new(ENABLED))
            .from(parameters::Entity)
            .to_owned();
        let row = db.query_one(&select).await.unwrap().unwrap();
        row.try_get("", ENABLED).unwrap()
    }

    #[tokio::test]
    async fn the_post_quantum_host_key_is_offered_only_on_a_new_install() {
        assert!(enabled_after_migrating("").await);
        assert!(!enabled_after_migrating("INSERT INTO users VALUES ('admin')").await);
    }
}
