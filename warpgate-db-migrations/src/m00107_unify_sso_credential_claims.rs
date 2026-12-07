use sea_orm::{ConnectionTrait, DbBackend, Statement};
use sea_orm_migration::prelude::*;
use uuid::Uuid;
use warpgate_db_entities::SsoCredential::scoped_claim_key;
use warpgate_db_entities::begin_write;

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
    ClaimName,
    ClaimValue,
    ClaimKey,
}

use CredentialsSso::{
    ClaimKey, ClaimName, ClaimValue, Email, Id, Provider, Subject, Table as SsoTable, UserId,
};

const CLAIMS_TABLE: &str = "credentials_sso_m00107_claims";
const LEGACY_TABLE: &str = "credentials_sso_m00107_legacy";
const BACKUP_TABLE: &str = "credentials_sso_m00107_backup";

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        migrate(manager, true).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        migrate(manager, false).await
    }
}

async fn migrate(manager: &SchemaManager<'_>, unify: bool) -> Result<(), DbErr> {
    if manager.get_database_backend() == DbBackend::Sqlite {
        let txn = begin_write(manager.get_connection()).await?;
        rebuild(&SchemaManager::new(&txn), unify).await?;
        txn.commit().await
    } else {
        rebuild(manager, unify).await
    }
}

async fn rebuild(manager: &SchemaManager<'_>, unify: bool) -> Result<(), DbErr> {
    let db = manager.get_connection();
    let mysql = manager.get_database_backend() == DbBackend::MySql;
    if mysql {
        let has_email = db
            .query_one_raw(Statement::from_string(
                DbBackend::MySql,
                "SELECT 1 FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'credentials_sso' AND column_name = 'email'",
            ))
            .await?
            .is_some();
        if has_email != unify {
            // If MySQL already swapped the tables, finish cleaning up the previous attempt.
            return drop_table_if_exists(manager, BACKUP_TABLE).await;
        }
    }

    let staging = if unify { CLAIMS_TABLE } else { LEGACY_TABLE };
    drop_table_if_exists(manager, staging).await?;
    let mut definition = Table::create();
    definition
        .table(Alias::new(staging))
        .col(ColumnDef::new(Id).uuid().not_null().primary_key())
        .col(ColumnDef::new(UserId).uuid().not_null())
        .col(ColumnDef::new(Provider).string().null())
        .col(ColumnDef::new(ClaimKey).string_len(64).null())
        .foreign_key(
            ForeignKey::create()
                .from(Alias::new(staging), UserId)
                .to(Alias::new("users"), Id)
                .on_delete(ForeignKeyAction::Cascade),
        );
    if unify {
        definition
            .col(ColumnDef::new(ClaimName).text().not_null())
            .col(ColumnDef::new(ClaimValue).text().not_null());
    } else {
        definition
            .col(ColumnDef::new(Email).string().null())
            .col(ColumnDef::new(Subject).string().null())
            .col(ColumnDef::new(ClaimName).text().null())
            .col(ColumnDef::new(ClaimValue).text().null());
    }
    manager.create_table(definition).await?;

    let mut index = Index::create();
    index.table(Alias::new(staging)).col(ClaimKey).unique();
    if unify {
        // The intermediate schema still owns the original claim-key index on PostgreSQL.
        index.name("credentials_sso__scoped_claim");
    } else {
        index.name("credentials_sso__claim_key");
        manager
            .create_index(
                Index::create()
                    .name("credentials_sso__provider_subject")
                    .table(Alias::new(staging))
                    .col(Provider)
                    .col(Subject)
                    .unique()
                    .to_owned(),
            )
            .await?;
    }
    manager.create_index(index).await?;

    let mut select = Query::select();
    select
        .from(SsoTable)
        .columns([Id, UserId, Provider, ClaimName, ClaimValue]);
    if unify {
        select.columns([Email, Subject]);
    }
    let mut skipped = 0;
    for row in db.query_all(&select).await? {
        let id: Uuid = row.try_get("", "id")?;
        let user_id: Uuid = row.try_get("", "user_id")?;
        let provider: Option<String> = row.try_get("", "provider")?;
        let name: Option<String> = row.try_get("", "claim_name")?;
        let value: Option<String> = row.try_get("", "claim_value")?;
        let mut insert = Query::insert();
        insert.into_table(Alias::new(staging));
        if unify {
            let email = usable(row.try_get("", "email")?).map(|value| ("email".to_owned(), value));
            let subject =
                usable(row.try_get("", "subject")?).map(|value| ("sub".to_owned(), value));
            // The intermediate credential API accepted these claim names as custom
            // fields, but only the dedicated email and subject fields could match them.
            let custom = usable(name)
                .filter(|name| !matches!(name.as_str(), "email" | "sub"))
                .zip(usable(value));
            let mut claims = [custom, email, subject].into_iter().flatten().peekable();
            if claims.peek().is_none() {
                skipped += 1;
                continue;
            }
            insert.columns([Id, UserId, Provider, ClaimName, ClaimValue, ClaimKey]);
            for (position, (name, value)) in claims.enumerate() {
                let credential_id = if position == 0 { id } else { Uuid::new_v4() };
                let key = if name == "email" {
                    None
                } else {
                    provider
                        .as_deref()
                        .map(|provider| scoped_claim_key(provider, &name, &value))
                };
                insert.values_panic([
                    credential_id.into(),
                    user_id.into(),
                    provider.clone().into(),
                    name.into(),
                    value.into(),
                    key.into(),
                ]);
            }
        } else {
            let name =
                name.ok_or_else(|| DbErr::Migration("SSO credential has no claim name".into()))?;
            let (email, subject, name, value) = match name.as_str() {
                "email" => (value, None, None, None),
                "sub" => (None, value, None, None),
                _ => (None, None, Some(name), value),
            };
            let key = match (&provider, &name, &value) {
                (Some(provider), Some(name), Some(value)) => {
                    Some(scoped_claim_key(provider, name, value))
                }
                _ => None,
            };
            insert.columns([
                Id, UserId, Provider, Email, Subject, ClaimName, ClaimValue, ClaimKey,
            ]);
            insert.values_panic([
                id.into(),
                user_id.into(),
                provider.into(),
                email.into(),
                subject.into(),
                name.into(),
                value.into(),
                key.into(),
            ]);
        }
        db.execute(&insert).await?;
    }
    if skipped > 0 {
        tracing::warn!(
            skipped,
            "Skipped SSO credentials without a usable claim during migration"
        );
    }

    if mysql {
        // MySQL DDL commits implicitly. Swap only after the staging data and indexes
        // are complete, then drop the backup. The swap itself is atomic.
        db.execute_unprepared(&format!(
            "RENAME TABLE credentials_sso TO {BACKUP_TABLE}, {staging} TO credentials_sso"
        ))
        .await?;
        drop_table_if_exists(manager, BACKUP_TABLE).await
    } else {
        manager
            .drop_table(Table::drop().table(SsoTable).to_owned())
            .await?;
        manager
            .rename_table(
                Table::rename()
                    .table(Alias::new(staging), SsoTable)
                    .to_owned(),
            )
            .await
    }
}

async fn drop_table_if_exists(manager: &SchemaManager<'_>, table: &str) -> Result<(), DbErr> {
    manager
        .drop_table(
            Table::drop()
                .table(Alias::new(table))
                .if_exists()
                .to_owned(),
        )
        .await
}

fn usable(value: Option<String>) -> Option<String> {
    value.filter(|value| !value.trim().is_empty() && !value.contains('\0'))
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::{Database, DatabaseConnection, FromQueryResult};
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};

    use super::*;
    use crate::Migrator;

    #[derive(FromQueryResult)]
    struct MigratedCredential {
        id: Uuid,
        user_id: Uuid,
        provider: Option<String>,
        claim_name: String,
        claim_value: String,
        claim_key: Option<String>,
    }

    async fn credentials(db: &DatabaseConnection) -> Vec<MigratedCredential> {
        db.query_all(
            Query::select()
                .from(SsoTable)
                .columns([Id, UserId, Provider, ClaimName, ClaimValue, ClaimKey]),
        )
        .await
        .unwrap()
        .iter()
        .map(|row| MigratedCredential::from_query_result(row, "").unwrap())
        .collect()
    }

    #[tokio::test]
    async fn splits_old_credentials_and_preserves_provider_scope() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        crate::migrate_up_to(&db, "m00107_unify_sso_credential_claims").await;
        let user_id = Uuid::from_u128(1);
        db.execute(
            Query::insert()
                .into_table(Alias::new("users"))
                .columns([
                    Id.into_iden(),
                    Alias::new("username").into_iden(),
                    Alias::new("description").into_iden(),
                    Alias::new("credential_policy").into_iden(),
                ])
                .values_panic([
                    user_id.into(),
                    "alice".into(),
                    "".into(),
                    serde_json::Value::Null.into(),
                ]),
        )
        .await
        .unwrap();
        for (id, provider, email, subject, name, value) in [
            (2, Some("idp"), Some("a@b"), Some("alice-sub"), None, None),
            (3, None, Some("a@b"), None, None, None),
            (4, Some("idp"), None, Some("other-sub"), None, None),
            (5, Some("idp"), None, None, Some("username"), Some("alice")),
            (
                6,
                Some("idp"),
                None,
                None,
                Some("email"),
                Some("unmatched@b"),
            ),
        ] {
            db.execute(
                Query::insert()
                    .into_table(SsoTable)
                    .columns([Id, UserId, Provider, Email, Subject, ClaimName, ClaimValue])
                    .values_panic([
                        Uuid::from_u128(id).into(),
                        user_id.into(),
                        provider.into(),
                        email.into(),
                        subject.into(),
                        name.into(),
                        value.into(),
                    ]),
            )
            .await
            .unwrap();
        }

        Migrator::up(&db, Some(1)).await.unwrap();
        let rows = credentials(&db).await;
        assert_eq!(rows.len(), 5);
        let has_claim = |id, provider, name, value| {
            rows.iter().any(|row| {
                row.id == Uuid::from_u128(id)
                    && row.provider.as_deref() == provider
                    && row.claim_name == name
                    && row.claim_value == value
            })
        };
        assert!(has_claim(2, Some("idp"), "email", "a@b"));
        assert!(has_claim(3, None, "email", "a@b"));
        assert!(has_claim(4, Some("idp"), "sub", "other-sub"));
        assert!(has_claim(5, Some("idp"), "username", "alice"));
        let subject = rows
            .iter()
            .find(|row| row.claim_value == "alice-sub")
            .unwrap();
        assert_eq!(subject.claim_name, "sub");
        assert_eq!(subject.provider.as_deref(), Some("idp"));
        assert_eq!(
            subject.claim_key,
            Some(scoped_claim_key("idp", "sub", "alice-sub"))
        );
        assert!(rows.iter().all(|row| row.user_id == user_id));

        Migrator::down(&db, Some(1)).await.unwrap();
        let rows = db
            .query_all(
                Query::select()
                    .from(SsoTable)
                    .columns([Email, Subject, ClaimName]),
            )
            .await
            .unwrap();
        assert_eq!(rows.len(), 5);
        for column in ["email", "subject", "claim_name"] {
            assert!(
                rows.iter()
                    .any(|row| row.try_get::<Option<String>>("", column).unwrap().is_some())
            );
        }
        Migrator::up(&db, Some(1)).await.unwrap();
        assert_eq!(credentials(&db).await.len(), 5);
    }
}
