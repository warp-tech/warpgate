use std::collections::HashMap;
use std::collections::hash_map::Entry;

use sea_orm::{ConnectionTrait, DbBackend, Statement};
use sea_orm_migration::prelude::*;
use uuid::Uuid;
use warpgate_db_entities::Parameters::get_config_migration_values;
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
    ClaimName,
    ClaimValue,
    ClaimKey,
}

use CredentialsSso::{ClaimKey, ClaimName, ClaimValue, Id, Provider, Table as SsoTable, UserId};

const SCOPED_INDEX: &str = "credentials_sso__provider_claim";
const LEGACY_INDEX: &str = "credentials_sso__scoped_claim";
const BACKUP_TABLE: &str = "credentials_sso_m00108_backup";

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        migrate(
            manager,
            Some(&get_config_migration_values().email_sso_providers),
        )
        .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        migrate(manager, None).await
    }
}

#[derive(Debug, Clone, sea_orm::FromQueryResult)]
struct Credential {
    id: Uuid,
    user_id: Uuid,
    provider: Option<String>,
    claim_name: String,
    claim_value: String,
}

fn scope_credentials(
    mut credentials: Vec<Credential>,
    email_providers: &[String],
) -> Result<Vec<Credential>, DbErr> {
    // Prefer explicitly scoped credentials and keep the lowest ID among duplicates
    // in the same scope.
    credentials.sort_by_key(|credential| (credential.provider.is_none(), credential.id));
    let mut scoped = HashMap::<_, (Uuid, Credential)>::new();
    for credential in credentials {
        let providers = match &credential.provider {
            Some(provider) if !provider.trim().is_empty() && !provider.contains('\0') => {
                std::slice::from_ref(provider)
            }
            None if credential.claim_name == "email" && !email_providers.is_empty() => {
                email_providers
            }
            _ => {
                return Err(DbErr::Migration(format!(
                    "SSO credential {} for user {} cannot be scoped to a provider. Assign it to a provider or remove it using the previous Warpgate version before upgrading.",
                    credential.id, credential.user_id,
                )));
            }
        };
        let mut id = credential.id;
        for provider in providers {
            let key = scoped_claim_key(provider, &credential.claim_name, &credential.claim_value);
            match scoped.entry(key) {
                Entry::Vacant(entry) => {
                    entry.insert((
                        credential.id,
                        Credential {
                            id,
                            provider: Some(provider.clone()),
                            ..credential.clone()
                        },
                    ));
                    id = Uuid::new_v4();
                }
                Entry::Occupied(entry) if entry.get().1.user_id == credential.user_id => (),
                Entry::Occupied(entry) => {
                    return Err(DbErr::Migration(format!(
                        "SSO credentials {} and {} map the same claim to different users at provider {provider:?}. Resolve this conflict using the previous Warpgate version before upgrading.",
                        entry.get().0,
                        credential.id,
                    )));
                }
            }
        }
    }
    Ok(scoped
        .into_values()
        .map(|(_, credential)| credential)
        .collect())
}

async fn migrate(
    manager: &SchemaManager<'_>,
    email_providers: Option<&[String]>,
) -> Result<(), DbErr> {
    if manager.get_database_backend() == DbBackend::Sqlite {
        let txn = begin_write(manager.get_connection()).await?;
        rebuild(&SchemaManager::new(&txn), email_providers).await?;
        txn.commit().await
    } else {
        rebuild(manager, email_providers).await
    }
}

async fn rebuild(
    manager: &SchemaManager<'_>,
    email_providers: Option<&[String]>,
) -> Result<(), DbErr> {
    use sea_orm::FromQueryResult;

    let enforce_scope = email_providers.is_some();
    let mysql = manager.get_database_backend() == DbBackend::MySql;
    let db = manager.get_connection();
    if mysql {
        let is_scoped = db
            .query_one_raw(Statement::from_string(
                DbBackend::MySql,
                format!("SELECT 1 FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = 'credentials_sso' AND index_name = '{SCOPED_INDEX}'"),
            ))
            .await?
            .is_some();
        if is_scoped == enforce_scope {
            return manager
                .drop_table(
                    Table::drop()
                        .table(Alias::new(BACKUP_TABLE))
                        .if_exists()
                        .to_owned(),
                )
                .await;
        }
    }
    let columns = [Id, UserId, Provider, ClaimName, ClaimValue];
    let credentials = db
        .query_all(Query::select().from(SsoTable).columns(columns))
        .await?
        .iter()
        .map(|row| Credential::from_query_result(row, ""))
        .collect::<Result<Vec<_>, _>>()?;
    let credentials = if let Some(email_providers) = email_providers {
        scope_credentials(credentials, email_providers)?
    } else {
        credentials
    };

    let (staging, index) = if enforce_scope {
        ("credentials_sso_m00108_scoped", SCOPED_INDEX)
    } else {
        ("credentials_sso_m00108_legacy", LEGACY_INDEX)
    };
    let table = Alias::new(staging);
    manager
        .drop_table(Table::drop().table(table.clone()).if_exists().to_owned())
        .await?;
    let mut provider = ColumnDef::new(Provider).string().to_owned();
    let mut key = ColumnDef::new(ClaimKey).string_len(64).to_owned();
    if enforce_scope {
        provider.not_null();
        key.not_null();
    }
    manager
        .create_table(
            Table::create()
                .table(table.clone())
                .col(ColumnDef::new(Id).uuid().not_null().primary_key())
                .col(ColumnDef::new(UserId).uuid().not_null())
                .col(provider)
                .col(ColumnDef::new(ClaimName).text().not_null())
                .col(ColumnDef::new(ClaimValue).text().not_null())
                .col(key)
                .foreign_key(
                    ForeignKey::create()
                        .from(table.clone(), UserId)
                        .to(Alias::new("users"), Id)
                        .on_delete(ForeignKeyAction::Cascade),
                )
                .to_owned(),
        )
        .await?;
    manager
        .create_index(
            Index::create()
                .name(index)
                .table(table.clone())
                .col(ClaimKey)
                .unique()
                .to_owned(),
        )
        .await?;
    for credential in credentials {
        let key = credential
            .provider
            .as_deref()
            .filter(|_| enforce_scope || credential.claim_name != "email")
            .map(|provider| {
                scoped_claim_key(provider, &credential.claim_name, &credential.claim_value)
            });
        db.execute(
            Query::insert()
                .into_table(table.clone())
                .columns([Id, UserId, Provider, ClaimName, ClaimValue, ClaimKey])
                .values_panic([
                    credential.id.into(),
                    credential.user_id.into(),
                    credential.provider.into(),
                    credential.claim_name.into(),
                    credential.claim_value.into(),
                    key.into(),
                ]),
        )
        .await?;
    }
    if mysql {
        // MySQL DDL commits implicitly. The rename swaps the fully populated table atomically.
        db.execute_unprepared(&format!(
            "RENAME TABLE credentials_sso TO {BACKUP_TABLE}, {staging} TO credentials_sso"
        ))
        .await?;
        manager
            .drop_table(Table::drop().table(Alias::new(BACKUP_TABLE)).to_owned())
            .await
    } else {
        manager
            .drop_table(Table::drop().table(SsoTable).to_owned())
            .await?;
        manager
            .rename_table(Table::rename().table(table, SsoTable).to_owned())
            .await
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::{Database, EntityTrait};
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_entities::SsoCredential;

    use super::*;

    fn email(id: u128, user: u128, provider: Option<&str>) -> Credential {
        Credential {
            id: Uuid::from_u128(id),
            user_id: Uuid::from_u128(user),
            provider: provider.map(str::to_owned),
            claim_name: "email".into(),
            claim_value: "alice@example.com".into(),
        }
    }

    #[test]
    fn refuses_ambiguous_or_unscoped_credentials() {
        let error = scope_credentials(
            vec![email(1, 10, Some("idp")), email(2, 20, None)],
            &["idp".into()],
        )
        .unwrap_err();
        assert!(error.to_string().contains("same claim to different users"));
        let error = scope_credentials(vec![email(2, 20, None)], &[]).unwrap_err();
        assert!(error.to_string().contains("cannot be scoped to a provider"));
    }

    #[tokio::test]
    async fn migrates_wildcards_into_explicit_providers_and_deduplicates_for_the_same_user() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        crate::migrate_up_to(&db, "m00108_scope_sso_credentials").await;
        let user_id = Uuid::from_u128(10);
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
        for (id, provider) in [(1, None), (2, Some("idp")), (3, Some("idp"))] {
            db.execute(
                Query::insert()
                    .into_table(SsoTable)
                    .columns([Id, UserId, Provider, ClaimName, ClaimValue])
                    .values_panic([
                        Uuid::from_u128(id).into(),
                        user_id.into(),
                        provider.into(),
                        "email".into(),
                        "alice@example.com".into(),
                    ]),
            )
            .await
            .unwrap();
        }
        let manager = SchemaManager::new(&db);
        assert!(migrate(&manager, Some(&[])).await.is_err());
        let providers = [
            "idp".into(),
            "other-email-idp".into(),
            "third-email-idp".into(),
        ];
        migrate(&manager, Some(&providers)).await.unwrap();
        let rows = SsoCredential::Entity::find().all(&db).await.unwrap();
        assert_eq!(rows.len(), 3);
        for provider in providers {
            let row = rows.iter().find(|row| row.provider == provider).unwrap();
            assert_eq!(row.user_id.0, user_id);
            assert_eq!(
                row.claim_key,
                scoped_claim_key(&provider, "email", "alice@example.com")
            );
            if provider == "idp" {
                assert_eq!(row.id, Uuid::from_u128(2));
            }
        }
    }
}
