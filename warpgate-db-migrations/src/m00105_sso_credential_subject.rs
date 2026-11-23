use sea_orm::{ConnectionTrait, DatabaseTransaction, DbBackend, StatementBuilder};
use sea_orm_migration::prelude::*;
use sea_orm_migration::sea_query::ForeignKeyAction;
use warpgate_db_entities::begin_write;

/// Adds `subject` and makes `email` nullable, since a credential matched by
/// subject may have no e-mail
#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(Iden, Clone, Copy)]
enum CredentialsSso {
    Table,
    Id,
    UserId,
    Provider,
    Email,
    Subject,
}

#[derive(Iden)]
enum Users {
    Table,
    Id,
}

const TMP: &str = "credentials_sso_new";
const INDEX: &str = "credentials_sso__provider_subject";

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.get_database_backend() == DbBackend::Sqlite {
            rebuild_on_sqlite(manager).await?;
        } else {
            manager
                .alter_table(
                    Table::alter()
                        .table(CredentialsSso::Table)
                        .add_column(ColumnDef::new(CredentialsSso::Subject).string().null())
                        .modify_column(ColumnDef::new(CredentialsSso::Email).string().null())
                        .to_owned(),
                )
                .await?;
        }

        // Subject-only credentials used to store an empty e-mail
        manager
            .exec_stmt(
                Query::update()
                    .table(CredentialsSso::Table)
                    .value(CredentialsSso::Email, Option::<String>::None)
                    .and_where(Expr::col(CredentialsSso::Email).eq(""))
                    .to_owned(),
            )
            .await?;

        // A `sub` identifies one account per provider. NULLs do not collide
        manager
            .create_index(
                Index::create()
                    .name(INDEX)
                    .table(CredentialsSso::Table)
                    .col(CredentialsSso::Provider)
                    .col(CredentialsSso::Subject)
                    .unique()
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_index(
                Index::drop()
                    .name(INDEX)
                    .table(CredentialsSso::Table)
                    .to_owned(),
            )
            .await?;
        manager
            .exec_stmt(
                Query::update()
                    .table(CredentialsSso::Table)
                    .value(CredentialsSso::Email, "")
                    .and_where(Expr::col(CredentialsSso::Email).is_null())
                    .to_owned(),
            )
            .await?;

        // SQLite keeps `email` nullable; with the NULLs gone it holds what the
        // older schema expects
        let mut alter = Table::alter();
        alter
            .table(CredentialsSso::Table)
            .drop_column(CredentialsSso::Subject);
        if manager.get_database_backend() != DbBackend::Sqlite {
            alter.modify_column(ColumnDef::new(CredentialsSso::Email).string().not_null());
        }
        manager.alter_table(alter).await
    }
}

/// SQLite cannot drop NOT NULL in place, so the table is rebuilt. Kept on one
/// connection: sea-orm only wraps migrations in a transaction on PostgreSQL,
/// and pooled SQLite connections holding an older schema snapshot reject the
/// statements otherwise
async fn rebuild_on_sqlite(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    let db = begin_write(manager.get_connection()).await?;
    let tmp = Alias::new(TMP);

    exec(
        &db,
        Table::create()
            .table(tmp.clone())
            .col(
                ColumnDef::new(CredentialsSso::Id)
                    .uuid()
                    .not_null()
                    .primary_key(),
            )
            .col(ColumnDef::new(CredentialsSso::UserId).uuid().not_null())
            .col(ColumnDef::new(CredentialsSso::Provider).string().null())
            .col(ColumnDef::new(CredentialsSso::Email).string().null())
            .col(ColumnDef::new(CredentialsSso::Subject).string().null())
            .foreign_key(
                ForeignKey::create()
                    .from(tmp.clone(), CredentialsSso::UserId)
                    .to(Users::Table, Users::Id)
                    .on_delete(ForeignKeyAction::Cascade),
            ),
    )
    .await?;

    let columns = r#""id", "user_id", "provider", "email""#;
    db.execute_unprepared(&format!(
        r#"INSERT INTO "{TMP}" ({columns}) SELECT {columns} FROM "credentials_sso""#
    ))
    .await?;

    exec(&db, Table::drop().table(CredentialsSso::Table)).await?;
    exec(&db, Table::rename().table(tmp, CredentialsSso::Table)).await?;

    db.commit().await
}

async fn exec<S: StatementBuilder>(db: &DatabaseTransaction, stmt: &S) -> Result<(), DbErr> {
    db.execute(stmt).await?;
    Ok(())
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::{ConnectionTrait, Database, DatabaseConnection, Statement};
    use sea_orm_migration::{MigrationName, MigratorTrait};
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};

    use crate::Migrator;

    async fn emails(db: &DatabaseConnection) -> Vec<Option<String>> {
        db.query_all_raw(Statement::from_string(
            db.get_database_backend(),
            "SELECT email FROM credentials_sso ORDER BY id",
        ))
        .await
        .unwrap()
        .iter()
        .map(|row| row.try_get("", "email").unwrap())
        .collect()
    }

    #[tokio::test]
    async fn empty_emails_become_null_and_back() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        crate::migrate_up_to(&db, "m00105_sso_credential_subject").await;

        db.execute_unprepared(
            "INSERT INTO users (id, username, description, credential_policy) \
             VALUES ('00000000-0000-0000-0000-000000000001', 'u', '', 'null');
             INSERT INTO credentials_sso (id, user_id, provider, email) VALUES
             ('00000000-0000-0000-0000-00000000000a', '00000000-0000-0000-0000-000000000001', 'idp', ''),
             ('00000000-0000-0000-0000-00000000000b', '00000000-0000-0000-0000-000000000001', NULL, 'a@b');",
        )
        .await
        .unwrap();

        Migrator::up(&db, None).await.unwrap();
        assert_eq!(emails(&db).await, [None, Some("a@b".into())]);

        // Roll back this migration and any added after it.
        let after = Migrator::migrations()
            .iter()
            .rev()
            .take_while(|m| m.name() != "m00104_ticket_origin")
            .count();
        Migrator::down(&db, Some(u32::try_from(after).unwrap()))
            .await
            .unwrap();
        assert_eq!(emails(&db).await, [Some(String::new()), Some("a@b".into())]);
    }
}
