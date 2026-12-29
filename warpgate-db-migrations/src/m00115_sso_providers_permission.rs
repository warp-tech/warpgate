use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const PERMISSION: &str = "sso_providers_manage";

fn admin_roles() -> Alias {
    Alias::new("admin_roles")
}

/// An SSO provider decides who its users are and which admin roles they get.
/// Only a role that could already edit the configuration and manage admin
/// roles is granted the permission. Roles created later start without it
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(admin_roles())
                    .add_column(
                        ColumnDef::new(Alias::new(PERMISSION))
                            .boolean()
                            .not_null()
                            .default(false),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .exec_stmt(
                Query::update()
                    .table(admin_roles())
                    .value(Alias::new(PERMISSION), true)
                    .and_where(Expr::col(Alias::new("config_edit")).eq(true))
                    .and_where(Expr::col(Alias::new("admin_roles_manage")).eq(true))
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(admin_roles())
                    .drop_column(Alias::new(PERMISSION))
                    .to_owned(),
            )
            .await
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::{ConnectionTrait, Database};
    use sea_orm_migration::prelude::*;

    use super::{Migration, PERMISSION, admin_roles};

    #[tokio::test]
    async fn only_a_role_with_both_permissions_is_granted_it() {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        db.execute_unprepared(
            "CREATE TABLE admin_roles (
                name TEXT NOT NULL, config_edit BOOLEAN NOT NULL,
                admin_roles_manage BOOLEAN NOT NULL
             );
             INSERT INTO admin_roles VALUES
                ('both', 1, 1), ('config', 1, 0), ('admin_roles', 0, 1), ('neither', 0, 0);",
        )
        .await
        .unwrap();

        Migration.up(&SchemaManager::new(&db)).await.unwrap();

        for (name, granted) in [
            ("both", true),
            ("config", false),
            ("admin_roles", false),
            ("neither", false),
        ] {
            let select = Query::select()
                .column(Alias::new(PERMISSION))
                .from(admin_roles())
                .and_where(Expr::col(Alias::new("name")).eq(name))
                .to_owned();
            let row = db.query_one(&select).await.unwrap().unwrap();
            assert_eq!(row.try_get::<bool>("", PERMISSION).unwrap(), granted);
        }
    }
}
