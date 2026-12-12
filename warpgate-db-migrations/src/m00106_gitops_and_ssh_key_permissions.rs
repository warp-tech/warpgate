use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const PERMISSIONS: [&str; 4] = [
    "gitops_manage",
    "ssh_keys_create",
    "ssh_keys_edit",
    "ssh_keys_delete",
];

fn admin_roles() -> Alias {
    Alias::new("admin_roles")
}

/// GitOps and SSH client keys were covered by `config_edit`. Every role that
/// has it is granted the four new permissions. Roles created later start
/// without them
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // SQLite adds only one column per `ALTER TABLE`
        for permission in PERMISSIONS {
            manager
                .alter_table(
                    Table::alter()
                        .table(admin_roles())
                        .add_column(
                            ColumnDef::new(Alias::new(permission))
                                .boolean()
                                .not_null()
                                .default(false),
                        )
                        .to_owned(),
                )
                .await?;
        }

        manager
            .exec_stmt(
                Query::update()
                    .table(admin_roles())
                    .values(PERMISSIONS.map(|permission| {
                        (Alias::new(permission), Expr::col(Alias::new("config_edit")))
                    }))
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for permission in PERMISSIONS {
            manager
                .alter_table(
                    Table::alter()
                        .table(admin_roles())
                        .drop_column(Alias::new(permission))
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::{ConnectionTrait, Database};
    use sea_orm_migration::prelude::*;

    use super::{Migration, PERMISSIONS, admin_roles};

    #[tokio::test]
    async fn only_a_role_with_config_edit_is_granted_them() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        db.execute_unprepared(
            "CREATE TABLE admin_roles (name TEXT NOT NULL, config_edit BOOLEAN NOT NULL);
             INSERT INTO admin_roles VALUES ('config', 1), ('other', 0);",
        )
        .await
        .unwrap();

        Migration.up(&SchemaManager::new(&db)).await.unwrap();

        for (name, granted) in [("config", true), ("other", false)] {
            let select = Query::select()
                .columns(PERMISSIONS.map(Alias::new))
                .from(admin_roles())
                .and_where(Expr::col(Alias::new("name")).eq(name))
                .to_owned();
            let row = db.query_one(&select).await.unwrap().unwrap();
            for permission in PERMISSIONS {
                assert_eq!(row.try_get::<bool>("", permission).unwrap(), granted);
            }
        }
    }
}
