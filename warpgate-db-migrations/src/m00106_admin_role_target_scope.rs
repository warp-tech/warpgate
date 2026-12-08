use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(Iden)]
enum AdminRoles {
    Table,
    Id,
    LimitedToTargets,
}

#[derive(Iden)]
enum Targets {
    Table,
    Id,
}

#[derive(Iden)]
enum AdminRoleTargets {
    Table,
    AdminRoleId,
    TargetId,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(AdminRoles::Table)
                    .add_column(
                        ColumnDef::new(AdminRoles::LimitedToTargets)
                            .boolean()
                            .not_null()
                            .default(false),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                Table::create()
                    .table(AdminRoleTargets::Table)
                    .col(
                        ColumnDef::new(AdminRoleTargets::AdminRoleId)
                            .uuid()
                            .not_null(),
                    )
                    .col(ColumnDef::new(AdminRoleTargets::TargetId).uuid().not_null())
                    .primary_key(
                        Index::create()
                            .col(AdminRoleTargets::AdminRoleId)
                            .col(AdminRoleTargets::TargetId),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .from(AdminRoleTargets::Table, AdminRoleTargets::AdminRoleId)
                            .to(AdminRoles::Table, AdminRoles::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .from(AdminRoleTargets::Table, AdminRoleTargets::TargetId)
                            .to(Targets::Table, Targets::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AdminRoleTargets::Table).to_owned())
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(AdminRoles::Table)
                    .drop_column(AdminRoles::LimitedToTargets)
                    .to_owned(),
            )
            .await
    }
}
