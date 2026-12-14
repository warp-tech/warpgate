use russh::keys::{Algorithm, PrivateKey};
use sea_orm_migration::prelude::*;
use tracing::info;
use uuid::Uuid;
use warpgate_common::helpers::rng::get_crypto_rng;
use warpgate_common::{StoredSecret, private_key_openssh, public_key_line};

#[derive(DeriveMigrationName)]
pub struct Migration;

const TABLE: &str = "ssh_client_keys";
const LABEL: &str = "client-mldsa44-ed25519";

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        let select = Query::select()
            .column(Alias::new("label"))
            .from(Alias::new(TABLE))
            .to_owned();

        let labels = db
            .query_all(&select)
            .await?
            .iter()
            .map(|row| row.try_get::<String>("", "label"))
            .collect::<Result<Vec<_>, _>>()?;

        // A new install gets all of its keys on first run
        if labels.is_empty() || labels.iter().any(|label| label.eq_ignore_ascii_case(LABEL)) {
            return Ok(());
        }

        info!("Generating SSH client key ({LABEL})");
        let generated = || {
            let key = PrivateKey::random(&mut get_crypto_rng(), Algorithm::MlDsa44Ed25519)
                .map_err(russh::keys::Error::from)?;
            let secret_key = StoredSecret::encrypted(private_key_openssh(&key)?)?;
            Ok::<_, warpgate_common::WarpgateError>((secret_key, public_key_line(&key)?))
        };
        let (secret_key, public_key) = generated()
            .map_err(|e| DbErr::Custom(format!("Failed to generate SSH client key: {e}")))?;

        let insert = Query::insert()
            .into_table(Alias::new(TABLE))
            .columns(["id", "label", "secret_key", "public_key", "is_default"].map(Alias::new))
            .values([
                Uuid::new_v4().into(),
                LABEL.into(),
                secret_key.into(),
                public_key.into(),
                // A target with no key selected keeps being offered only the keys it had
                false.into(),
            ])
            .map_err(|e| DbErr::Custom(e.to_string()))?
            .to_owned();
        db.execute(&insert).await?;
        Ok(())
    }

    async fn down(&self, _manager: &SchemaManager) -> Result<(), DbErr> {
        Ok(())
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use russh::keys::{Algorithm, decode_secret_key};
    use sea_orm::{ConnectionTrait, Database, DatabaseConnection, EntityTrait, Statement};
    use sea_orm_migration::MigratorTrait;
    use warpgate_common::MaybeSecretRef;
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_entities::SshClientKey;

    use super::LABEL;
    use crate::Migrator;

    async fn migrated_with(existing_keys: &str) -> DatabaseConnection {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        crate::migrate_up_to(&db, "m00110_ssh_post_quantum_client_key").await;
        db.execute_raw(Statement::from_string(
            db.get_database_backend(),
            existing_keys.to_owned(),
        ))
        .await
        .unwrap();
        Migrator::up(&db, Some(1)).await.unwrap();
        db
    }

    #[tokio::test]
    async fn an_install_with_client_keys_gets_a_non_default_post_quantum_one() {
        let db = migrated_with(
            "INSERT INTO ssh_client_keys (id, label, secret_key, public_key, is_default)
             VALUES (randomblob(16), 'client-ed25519', '', 'existing', 1)",
        )
        .await;

        let key = SshClientKey::Entity::find()
            .all(&db)
            .await
            .unwrap()
            .into_iter()
            .find(|key| key.label == LABEL)
            .unwrap();
        assert!(!key.is_default);
        let MaybeSecretRef::Inline(secret_key) = &key.secret_key else {
            panic!("expected an inline key");
        };
        let decoded = decode_secret_key(secret_key.reveal().unwrap().expose_secret(), None);
        assert_eq!(decoded.unwrap().algorithm(), Algorithm::MlDsa44Ed25519);
    }

    #[tokio::test]
    async fn an_install_without_client_keys_is_left_for_the_first_run_to_fill() {
        let db = migrated_with("SELECT 1").await;
        assert!(
            SshClientKey::Entity::find()
                .one(&db)
                .await
                .unwrap()
                .is_none()
        );
    }
}
