use std::time::Duration;

use sea_orm::ConnectionTrait;
use sea_orm_migration::prelude::*;
use warpgate_db_entities::Parameters::{ConfigMigrationValues, get_config_migration_values};

use crate::m00010_parameters::parameters;

/// The SSH timeouts move out of the config file into the parameters row.
#[derive(DeriveMigrationName)]
pub struct Migration;

const INACTIVITY_TIMEOUT: &str = "ssh_inactivity_timeout_seconds";
const KEEPALIVE_INTERVAL: &str = "ssh_keepalive_interval_seconds";
const TARGET_HANDSHAKE_TIMEOUT: &str = "ssh_target_handshake_timeout_seconds";

fn seconds(duration: Duration) -> u64 {
    duration.as_secs().clamp(1, i32::MAX.unsigned_abs().into())
}

async fn up(manager: &SchemaManager<'_>, config: &ConfigMigrationValues) -> Result<(), DbErr> {
    // SQLite adds only one column per `ALTER TABLE`
    for column in [
        ColumnDef::new(Alias::new(INACTIVITY_TIMEOUT))
            .integer()
            .not_null()
            .default(300)
            .to_owned(),
        ColumnDef::new(Alias::new(KEEPALIVE_INTERVAL))
            .integer()
            .null()
            .to_owned(),
        ColumnDef::new(Alias::new(TARGET_HANDSHAKE_TIMEOUT))
            .integer()
            .null()
            .default(30)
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

    let imported: Vec<_> = [
        config
            .ssh_inactivity_timeout
            .map(|timeout| (INACTIVITY_TIMEOUT, Some(seconds(timeout)))),
        config
            .ssh_keepalive_interval
            .map(|interval| (KEEPALIVE_INTERVAL, Some(seconds(interval)))),
        config.ssh_target_handshake_timeout.map(|timeout| {
            // `0s` waited indefinitely
            let value = (!timeout.is_zero()).then(|| seconds(timeout));
            (TARGET_HANDSHAKE_TIMEOUT, value)
        }),
    ]
    .into_iter()
    .flatten()
    .collect();
    if !imported.is_empty() {
        let mut stmt = Query::update();
        stmt.table(parameters::Entity);
        for (column, value) in imported {
            stmt.value(Alias::new(column), value);
        }
        manager.get_connection().execute(&stmt).await?;
    }
    Ok(())
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        up(manager, get_config_migration_values()).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for column in [
            INACTIVITY_TIMEOUT,
            KEEPALIVE_INTERVAL,
            TARGET_HANDSHAKE_TIMEOUT,
        ] {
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
    use std::time::Duration;

    use sea_orm::{ConnectionTrait, Database};
    use sea_orm_migration::prelude::*;
    use warpgate_db_entities::Parameters::ConfigMigrationValues;

    use super::{INACTIVITY_TIMEOUT, KEEPALIVE_INTERVAL, TARGET_HANDSHAKE_TIMEOUT, up};
    use crate::m00010_parameters::parameters;

    async fn migrated(config: ConfigMigrationValues) -> (i32, Option<i32>, Option<i32>) {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        db.execute_unprepared(
            "CREATE TABLE parameters (id TEXT NOT NULL);
             INSERT INTO parameters VALUES ('parameters');",
        )
        .await
        .unwrap();

        up(&SchemaManager::new(&db), &config).await.unwrap();

        let select = Query::select()
            .columns([
                Alias::new(INACTIVITY_TIMEOUT),
                Alias::new(KEEPALIVE_INTERVAL),
                Alias::new(TARGET_HANDSHAKE_TIMEOUT),
            ])
            .from(parameters::Entity)
            .to_owned();
        let row = db.query_one(&select).await.unwrap().unwrap();
        (
            row.try_get("", INACTIVITY_TIMEOUT).unwrap(),
            row.try_get("", KEEPALIVE_INTERVAL).unwrap(),
            row.try_get("", TARGET_HANDSHAKE_TIMEOUT).unwrap(),
        )
    }

    #[tokio::test]
    async fn the_config_values_are_imported() {
        assert_eq!(
            migrated(ConfigMigrationValues::default()).await,
            (300, None, Some(30))
        );
        assert_eq!(
            migrated(ConfigMigrationValues {
                ssh_inactivity_timeout: Some(Duration::from_secs(1800)),
                ssh_keepalive_interval: Some(Duration::from_secs(60)),
                ssh_target_handshake_timeout: Some(Duration::from_secs(10)),
                ..Default::default()
            })
            .await,
            (1800, Some(60), Some(10))
        );
    }

    #[tokio::test]
    async fn a_zero_handshake_timeout_becomes_no_deadline() {
        let (_, _, handshake) = migrated(ConfigMigrationValues {
            ssh_target_handshake_timeout: Some(Duration::ZERO),
            ..Default::default()
        })
        .await;
        assert_eq!(handshake, None);
    }
}
