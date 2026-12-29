use std::collections::HashSet;

use sea_orm::{
    ActiveModelTrait, ConnectionTrait, DbBackend, EntityName, EntityTrait, IntoActiveModel, Schema,
    Set, Statement,
};
use sea_orm_migration::prelude::*;
use tracing::warn;
use uuid::Uuid;
use warpgate_db_entities::begin_write;

use crate::m00114_sso_providers::sso_provider;

/// `credentials_sso` before this migration
mod by_name {
    use sea_orm::entity::prelude::*;
    use uuid::Uuid;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "credentials_sso")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: Uuid,
        pub user_id: Uuid,
        pub provider: Option<String>,
        pub email: Option<String>,
        pub subject: Option<String>,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

/// `credentials_sso` after this migration. It is built under this name next to
/// the old table and then renamed
mod by_id {
    use sea_orm::entity::prelude::*;
    use uuid::Uuid;

    use crate::m00008_users::user;
    use crate::m00114_sso_providers::sso_provider;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "credentials_sso_new")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: Uuid,
        pub user_id: Uuid,
        pub provider_id: Uuid,
        pub bootstrap_value: Option<String>,
        pub bootstrap_claim: Option<String>,
        pub subject: Option<String>,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {
        #[sea_orm(
            belongs_to = "user::Entity",
            from = "Column::UserId",
            to = "user::Column::Id",
            on_delete = "Cascade"
        )]
        User,
        #[sea_orm(
            belongs_to = "sso_provider::Entity",
            from = "Column::ProviderId",
            to = "sso_provider::Column::Id",
            on_delete = "Cascade"
        )]
        Provider,
    }

    impl ActiveModelBehavior for ActiveModel {}
}

const TABLE: &str = "credentials_sso";
const INDEX: &str = "credentials_sso__provider_id_subject";
const MATCH_BY: &str = "match_by";
const BOOTSTRAP_CLAIM: &str = "bootstrap_claim";
const EMAIL_CLAIM: &str = "email";

struct Provider {
    id: Uuid,
    name: String,
    /// Logins match a credential without a subject by its e-mail
    by_email: bool,
}

/// Every credential gets a provider, since a subject is only unique within
/// one:
///
/// * A credential without a provider matched its e-mail at every provider.
///   It becomes one credential per provider.
/// * A credential for a provider that does not exist is dropped. So is one
///   without a provider when there are no providers. Neither could log in.
/// * Where logins match by e-mail, one credential took every login with its
///   e-mail: the first by ID. Other credentials with that e-mail and no
///   subject are dropped: they would start to match once the first one is
///   bound to its subject. So are those whose e-mail differs by case only:
///   logins match a pending credential whatever the case.
fn rebind(providers: &[Provider], mut credentials: Vec<by_name::Model>) -> Vec<by_id::Model> {
    credentials.sort_by_key(|credential| credential.id);
    let mut taken = HashSet::new();
    let mut rebound = Vec::new();

    for credential in credentials {
        let email = credential.email.filter(|email| !email.is_empty());
        let targets: Vec<(&Provider, Option<String>)> = match &credential.provider {
            Some(name) => providers
                .iter()
                .filter(|provider| &provider.name == name)
                .map(|provider| (provider, credential.subject.clone()))
                .collect(),
            // A subject without a provider never matched
            None => providers.iter().map(|provider| (provider, None)).collect(),
        };
        if targets.is_empty() {
            warn!(
                credential = %credential.id,
                provider = ?credential.provider,
                "Dropping an SSO credential: its provider does not exist"
            );
        }

        let mut id = Some(credential.id);
        for (provider, subject) in targets {
            if email.is_none() && subject.is_none() {
                continue;
            }
            if provider.by_email
                && let Some(email) = &email
                && !taken.insert((provider.id, email.to_lowercase()))
                && subject.is_none()
            {
                warn!(
                    credential = %credential.id,
                    provider = %provider.name,
                    "Dropping an SSO credential: an older credential has the same e-mail"
                );
                continue;
            }
            rebound.push(by_id::Model {
                id: id.take().unwrap_or_else(Uuid::new_v4),
                user_id: credential.user_id,
                provider_id: provider.id,
                bootstrap_claim: email.as_ref().map(|_| EMAIL_CLAIM.to_owned()),
                bootstrap_value: email.clone(),
                subject,
            });
        }
    }
    rebound
}

/// Replaces `match_by` with the bootstrap claim and returns the providers.
/// `match_by: subject` never matched a credential without a subject
async fn convert_providers<C: ConnectionTrait>(db: &C) -> Result<Vec<Provider>, DbErr> {
    let mut providers = Vec::new();
    for row in sso_provider::Entity::find().all(db).await? {
        let mut config = row.config.clone();
        if let Some(config) = config.as_object_mut()
            && let Some(match_by) = config.remove(MATCH_BY)
        {
            let claim = match match_by.as_str() {
                Some("subject") => serde_json::Value::Null,
                _ => EMAIL_CLAIM.into(),
            };
            config.insert(BOOTSTRAP_CLAIM.into(), claim);
        }
        providers.push(Provider {
            id: row.id,
            name: row.name.clone(),
            // A config without the key is read as `email`
            by_email: !config.get(BOOTSTRAP_CLAIM).is_some_and(|c| c.is_null()),
        });
        if config != row.config {
            let mut row = row.into_active_model();
            row.config = Set(config);
            row.update(db).await?;
        }
    }
    Ok(providers)
}

/// SQLite can add neither a NOT NULL column nor a foreign key in place
async fn replace_table<C: ConnectionTrait>(
    db: &C,
    credentials: Vec<by_id::Model>,
) -> Result<(), DbErr> {
    // Left behind by a failed run where DDL is not transactional
    db.execute(Table::drop().table(by_id::Entity).if_exists())
        .await?;
    db.execute(&Schema::new(db.get_database_backend()).create_table_from_entity(by_id::Entity))
        .await?;
    // Chunked to stay under the limit of bound parameters
    for chunk in credentials.chunks(1000) {
        by_id::Entity::insert_many(chunk.iter().cloned().map(by_id::ActiveModel::from))
            .exec(db)
            .await?;
    }
    // A `sub` identifies one account per provider. NULLs do not collide
    db.execute(
        Index::create()
            .name(INDEX)
            .table(by_id::Entity)
            .col(by_id::Column::ProviderId)
            .col(by_id::Column::Subject)
            .unique(),
    )
    .await?;
    db.execute(Table::drop().table(Alias::new(TABLE))).await?;
    swap_in(db).await
}

async fn swap_in<C: ConnectionTrait>(db: &C) -> Result<(), DbErr> {
    db.execute(Table::rename().table(by_id::Entity, Alias::new(TABLE)))
        .await?;
    Ok(())
}

/// The table's column names. Empty if there is no such table
async fn columns<C: ConnectionTrait>(db: &C, table: &str) -> Result<Vec<String>, DbErr> {
    let backend = db.get_database_backend();
    let sql = match backend {
        DbBackend::Sqlite => format!("SELECT name FROM pragma_table_info('{table}')"),
        DbBackend::Postgres => format!(
            "SELECT column_name::text FROM information_schema.columns \
             WHERE table_schema = current_schema() AND table_name = '{table}'"
        ),
        // MySQL 8 returns the names as binary without the cast
        _ => format!(
            "SELECT CAST(column_name AS CHAR) FROM information_schema.columns \
             WHERE table_schema = DATABASE() AND table_name = '{table}'"
        ),
    };
    db.query_all_raw(Statement::from_string(backend, sql))
        .await?
        .iter()
        .map(|row| row.try_get_by_index(0))
        .collect()
}

async fn up<C: ConnectionTrait>(db: &C) -> Result<(), DbErr> {
    let current = columns(db, TABLE).await?;
    // MySQL does not roll DDL back. A run that stopped after dropping the
    // table left its finished replacement behind
    if current.is_empty() && !columns(db, by_id::Entity.table_name()).await?.is_empty() {
        return swap_in(db).await;
    }
    // `down` reverts nothing
    if current.iter().any(|column| column == "provider_id") {
        return Ok(());
    }
    let providers = convert_providers(db).await?;
    let credentials = by_name::Entity::find().all(db).await?;
    replace_table(db, rebind(&providers, credentials)).await
}

#[derive(DeriveMigrationName)]
pub struct Migration;

// sea-orm wraps a migration in a transaction on PostgreSQL only. On SQLite the
// rebuild has to stay on one connection: a pooled connection with an older
// schema snapshot rejects the statements
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.get_database_backend() == DbBackend::Sqlite {
            let db = begin_write(manager.get_connection()).await?;
            up(&db).await?;
            db.commit().await
        } else {
            up(manager.get_connection()).await
        }
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        Ok(())
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::{
        ConnectionTrait, Database, DatabaseConnection, DbBackend, EntityTrait, FromQueryResult,
        QueryOrder, Statement,
    };
    use sea_orm_migration::MigratorTrait;
    use serde_json::json;
    use uuid::Uuid;
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};

    use super::{Provider, by_id, by_name, rebind, sso_provider};
    use crate::Migrator;

    fn id(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    fn credential(
        n: u128,
        provider: Option<&str>,
        email: Option<&str>,
        subject: Option<&str>,
    ) -> by_name::Model {
        by_name::Model {
            id: id(n),
            user_id: id(n + 100),
            provider: provider.map(str::to_owned),
            email: email.map(str::to_owned),
            subject: subject.map(str::to_owned),
        }
    }

    fn provider(n: u128, name: &str, by_email: bool) -> Provider {
        Provider {
            id: id(n),
            name: name.to_owned(),
            by_email,
        }
    }

    async fn migrated(db: &DatabaseConnection) -> Vec<by_id::Model> {
        by_id::Model::find_by_statement(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT * FROM credentials_sso",
        ))
        .all(db)
        .await
        .unwrap()
    }

    /// (credential's user, provider, value, subject)
    fn summary(rebound: &[by_id::Model]) -> Vec<(u128, u128, Option<&str>, Option<&str>)> {
        rebound
            .iter()
            .map(|c| {
                (
                    c.user_id.as_u128() - 100,
                    c.provider_id.as_u128(),
                    c.bootstrap_value.as_deref(),
                    c.subject.as_deref(),
                )
            })
            .collect()
    }

    #[test]
    fn a_credential_without_a_provider_is_copied_to_each() {
        let providers = [provider(1, "a", true), provider(2, "b", true)];
        let rebound = rebind(
            &providers,
            vec![credential(10, None, Some("x@y"), Some("ignored"))],
        );
        assert_eq!(
            summary(&rebound),
            [(10, 1, Some("x@y"), None), (10, 2, Some("x@y"), None)]
        );
        assert_eq!(rebound[0].id, id(10));
        assert_ne!(rebound[1].id, id(10));
    }

    #[test]
    fn credentials_that_could_not_log_in_are_dropped() {
        let providers = [provider(1, "a", true)];
        let rebound = rebind(
            &providers,
            vec![
                credential(10, Some("gone"), Some("x@y"), None),
                credential(11, Some("a"), Some(""), None),
            ],
        );
        assert!(rebound.is_empty());
        assert!(rebind(&[], vec![credential(10, None, Some("x@y"), None)]).is_empty());
    }

    #[test]
    fn a_shadowed_pending_credential_is_dropped() {
        let providers = [provider(1, "email", true), provider(2, "subject", false)];
        let rebound = rebind(
            &providers,
            vec![
                credential(10, Some("email"), Some("x@y"), Some("sub")),
                credential(11, Some("email"), Some("x@y"), None),
                credential(12, Some("email"), Some("x@y"), Some("other")),
                credential(15, Some("email"), Some("X@Y"), None),
                credential(13, Some("subject"), Some("x@y"), Some("sub")),
                credential(14, Some("subject"), Some("x@y"), None),
            ],
        );
        assert_eq!(
            summary(&rebound),
            [
                (10, 1, Some("x@y"), Some("sub")),
                (12, 1, Some("x@y"), Some("other")),
                (13, 2, Some("x@y"), Some("sub")),
                (14, 2, Some("x@y"), None),
            ]
        );
    }

    #[tokio::test]
    async fn rebinds() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        crate::migrate_up_to(&db, "m00116_sso_subject_binding").await;

        let config = |match_by: &str| {
            json!({ "name": "x", "match_by": match_by, "provider": { "type": "custom" } })
                .to_string()
        };
        db.execute_unprepared(&format!(
            "INSERT INTO users (id, username, description, credential_policy) \
             VALUES (X'00000000000000000000000000000001', 'u', '', 'null');
             INSERT INTO sso_providers (id, name, config) VALUES
             (X'000000000000000000000000000000a1', 'by-email', '{}'),
             (X'000000000000000000000000000000a2', 'by-subject', '{}');
             INSERT INTO credentials_sso (id, user_id, provider, email, subject) VALUES
             (X'0000000000000000000000000000000a', X'00000000000000000000000000000001', 'by-email', 'a@b', 'sub'),
             (X'0000000000000000000000000000000b', X'00000000000000000000000000000001', 'gone', 'a@b', NULL);",
            config("email"),
            config("subject"),
        ))
        .await
        .unwrap();

        Migrator::up(&db, Some(1)).await.unwrap();

        let claims: Vec<_> = sso_provider::Entity::find()
            .order_by_asc(sso_provider::Column::Name)
            .all(&db)
            .await
            .unwrap()
            .into_iter()
            .map(|p| {
                assert!(p.config.get("match_by").is_none());
                p.config["bootstrap_claim"].clone()
            })
            .collect();
        assert_eq!(claims, [json!("email"), json!(null)]);

        let credentials = migrated(&db).await;
        let [credential] = &credentials[..] else {
            panic!("expected one credential");
        };
        assert_eq!(credential.provider_id.as_u128(), 0xa1);
        assert_eq!(credential.bootstrap_value.as_deref(), Some("a@b"));
        assert_eq!(credential.bootstrap_claim.as_deref(), Some("email"));
        assert_eq!(credential.subject.as_deref(), Some("sub"));

        // The provider takes its credentials along
        db.execute_unprepared("PRAGMA foreign_keys = ON; DELETE FROM sso_providers")
            .await
            .unwrap();
        assert!(migrated(&db).await.is_empty());
    }
}
