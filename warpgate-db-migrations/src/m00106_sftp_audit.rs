use sea_orm_migration::prelude::*;

use crate::m00010_parameters::parameters;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(parameters::Entity)
                    .add_column(
                        ColumnDef::new(Alias::new("sftp_audit"))
                            .boolean()
                            .not_null()
                            .default(false),
                    )
                    .to_owned(),
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(parameters::Entity)
                    .drop_column(Alias::new("sftp_audit"))
                    .to_owned(),
            )
            .await?;

        Ok(())
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::{Database, EntityTrait, IntoActiveModel, Set};
    use sea_orm_migration::MigratorTrait;
    use warpgate_db_entities::Parameters::{
        self, ConfigMigrationValues, set_config_migration_values,
    };

    use crate::Migrator;

    #[tokio::test]
    async fn existing_parameters_survive_upgrade_and_rollback() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        crate::migrate_up_to(&db, "m00106_sftp_audit").await;

        // The current typed model can update known columns before the new one exists.
        let mut existing = Parameters::ActiveModel::default();
        // Read the original id through the historical typed entity.
        let row = crate::m00010_parameters::parameters::Entity::find()
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        existing.id = Set(row.id);
        existing.banner = Set("keep this banner".into());
        existing.record_scp = Set(false);
        // Avoid RETURNING the current model while the column is still absent.
        Parameters::Entity::update_many()
            .set(existing)
            .exec(&db)
            .await
            .unwrap();

        Migrator::up(&db, Some(1)).await.unwrap();
        let upgraded = Parameters::Entity::get(&db).await.unwrap();
        assert_eq!(upgraded.id, row.id);
        assert_eq!(upgraded.banner, "keep this banner");
        assert!(!upgraded.record_scp);
        assert!(!upgraded.sftp_audit);
        let mut enabled = upgraded.clone().into_active_model();
        enabled.sftp_audit = Set(true);
        Parameters::Entity::update(enabled).exec(&db).await.unwrap();

        Migrator::down(&db, Some(1)).await.unwrap();
        // Reapplying proves the column was removed and defaults to false again.
        Migrator::up(&db, Some(1)).await.unwrap();
        assert_eq!(Parameters::Entity::get(&db).await.unwrap(), upgraded);
    }
}
