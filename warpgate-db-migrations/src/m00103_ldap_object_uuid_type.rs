// users.ldap_object_uuid was broken in m00021 since migration create it as as a string column instead of UUID
// SQLite wasn't affected
use sea_orm::DbBackend;
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        match manager.get_database_backend() {
            // VARCHAR -> uuid has no assignment cast, so it needs an explicit USING
            DbBackend::Postgres => {
                manager
                    .get_connection()
                    .execute_unprepared(
                        r#"ALTER TABLE "users" ALTER COLUMN "ldap_object_uuid" TYPE uuid USING "ldap_object_uuid"::uuid"#,
                    )
                    .await?;
                Ok(())
            }
            DbBackend::MySql => {
                manager
                    .alter_table(
                        Table::alter()
                            .table(Alias::new("users"))
                            .modify_column(
                                ColumnDef::new(Alias::new("ldap_object_uuid")).uuid().null(),
                            )
                            .to_owned(),
                    )
                    .await
            }
            _ => Ok(()),
        }
    }

    // ponytail: the UUID column is what every version's entity expects, so
    // reverting to the string type would only reintroduce the decode failure
    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        Ok(())
    }
}
