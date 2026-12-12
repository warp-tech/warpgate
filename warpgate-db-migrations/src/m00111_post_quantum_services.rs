use sea_orm_migration::prelude::*;

use crate::helpers::string_default_value;
use crate::m00010_parameters::parameters;

#[derive(DeriveMigrationName)]
pub struct Migration;

const COLUMN: &str = "post_quantum_only_services";
/// The analytics endpoint offers a post-quantum key exchange
const DEFAULT: &str = r#"["Analytics"]"#;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(parameters::Entity)
                    .add_column(
                        ColumnDef::new(Alias::new(COLUMN))
                            .json()
                            .not_null()
                            .default(string_default_value(
                                manager.get_database_backend(),
                                DEFAULT,
                            )),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(parameters::Entity)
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
    use warpgate_common::{PostQuantumService, ProtocolSet, ServiceSet};
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};

    use crate::Migrator;

    #[tokio::test]
    async fn the_parameters_row_gets_the_default_policy() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        crate::migrate_up_to(&db, "m00111_post_quantum_services").await;
        Migrator::up(&db, Some(1)).await.unwrap();

        let row = db
            .query_one_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT post_quantum_only_clients, post_quantum_only_targets,
                        post_quantum_only_services
                 FROM parameters"
                    .to_owned(),
            ))
            .await
            .unwrap()
            .unwrap();
        let clients: ProtocolSet = row.try_get("", "post_quantum_only_clients").unwrap();
        let targets: ProtocolSet = row.try_get("", "post_quantum_only_targets").unwrap();
        let services: ServiceSet = row.try_get("", "post_quantum_only_services").unwrap();
        assert_eq!(clients, ProtocolSet::default());
        assert_eq!(targets, ProtocolSet::default());
        assert_eq!(
            services,
            [PostQuantumService::Analytics].into_iter().collect()
        );
    }
}
